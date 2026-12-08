"""Multi-switch lab & topology coordinator: peer virtual switches (0..N), lab-level clock/catalog/revisions,
coupled links, STP, LLDP, and L2/L3 FDB/ARP simulation."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import heapq
import json
import os
import re
from collections import defaultdict, deque
from pathlib import Path

from pydantic import ValidationError

from .access_commands import merge_supplicant
from .common import CommandError, event_resource_label, fixed_port, require
from .csr import (
    adcs_subject_override_warning,
    parse_signed_certificate_bundle,
    private_key_spki,
    verify_certificate_matches_key,
)
from .engine import Engine
from .models import (
    CertificateAuthority,
    Configuration,
    Endpoint,
    Link,
    Port,
    RadiusMaterial,
    SnmpSettings,
    SupplicantTemplate,
    allocate_lab_ip,
    check_material_dependents,
    configuration_error,
    copy_radius_settings,
    copy_vlans,
    effective_management_ip,
    initial_configuration,
    port_mac,
    random_switch_base_mac,
    resolve_lldp_port_desc,
    resolve_lldp_port_id,
    switch_l3_interfaces,
    uid,
)
from .snmp import SnmpAdapter
from .storage import Store, reconciled_startup, split_configuration

MAX_SWITCHES = 64
MAX_LINKS = 256
LAB_ENDPOINT_LIMIT = 10000
LAB_SOURCE_LIMIT = 40000
LAB_MATERIAL_LIMIT = 128
LAB_TEMPLATE_LIMIT = 256
LAB_CA_LIMIT = 32
SWITCH_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")


def _link_peer_equal(a, b):
    """Compare desired vs installed link_peers ignoring assigned rem_index."""
    if set(a) != set(b):
        return False
    for pid, pa in a.items():
        pb = b[pid]
        if {k: v for k, v in pa.items() if k != "lldp_neighbor"} != {k: v for k, v in pb.items() if k != "lldp_neighbor"}:
            return False
        na, nb = pa.get("lldp_neighbor"), pb.get("lldp_neighbor")
        if (na is None) != (nb is None):
            return False
        if na is not None:
            if {k: v for k, v in na.items() if k != "rem_index"} != {k: v for k, v in nb.items() if k != "rem_index"}:
                return False
    return True


def _transit_vlans(peer_cfg, peer_port, local_cfg, local_port):
    """Return the set of local VIDs that can arrive on local_port from peer_port."""
    if local_port.authentication.control == "force-unauthorized":
        return set()
    admitted = set()
    for vid in peer_port.admitted:
        if vid not in peer_cfg.vlans or vid in peer_port.forbidden:
            continue
        incoming = local_port.pvid if vid in peer_port.untagged else vid
        if incoming in local_cfg.vlans and incoming in local_port.admitted and incoming not in local_port.forbidden:
            admitted.add(incoming)
    return admitted


def _stp_summary_equal(desired: dict, installed: dict) -> bool:
    for key in ("designated_root_mac", "root_cost", "root_port"):
        if desired.get(key) != installed.get(key):
            return False
    return True


def compute_stp_details(engines, links, *, down_switches=frozenset()):
    """Compute operational status, deterministic loop-free spanning tree states,
    per-switch root/cost/port details, and per-link designated bridge metadata."""
    op_up = {}
    stp_state = {}
    adj = defaultdict(list)

    for lid, link in links.items():
        eng_a = engines.get(link.a_switch_id)
        eng_b = engines.get(link.b_switch_id)
        if eng_a is None or eng_b is None:
            op_up[lid] = False
            stp_state[lid] = "down"
            continue
        pa = eng_a.state.cfg.ports.get(link.a_port_id)
        pb = eng_b.state.cfg.ports.get(link.b_port_id)
        if pa is None or pb is None:
            op_up[lid] = False
            stp_state[lid] = "down"
            continue
        is_up = (
            link.admin_up
            and link.a_switch_id not in down_switches
            and link.b_switch_id not in down_switches
            and pa.admin_up and not pa.forced_down
            and pb.admin_up and not pb.forced_down
        )
        op_up[lid] = is_up
        if not is_up:
            stp_state[lid] = "down"
        elif link.stp_blocked:
            stp_state[lid] = "blocking"
        else:
            cost = max(1, 20_000_000 // max(1, link.speed_mbps))
            adj[link.a_switch_id].append((link.b_switch_id, lid, cost, pa.bridge_port, pb.bridge_port))
            adj[link.b_switch_id].append((link.a_switch_id, lid, cost, pb.bridge_port, pa.bridge_port))

    visited_comp = set()
    tree_links = set()
    root_by_switch = {}
    root_cost_by_switch = {}
    root_port_by_switch = {}

    for sid in sorted(engines):
        if sid in visited_comp:
            continue
        comp = []
        queue = deque([sid])
        visited_comp.add(sid)
        while queue:
            cur = queue.popleft()
            comp.append(cur)
            for nxt, *_ in adj.get(cur, ()):
                if nxt not in visited_comp:
                    visited_comp.add(nxt)
                    queue.append(nxt)
        root = min(comp, key=lambda x: (engines[x].state.cfg.switch.base_mac, x))
        for member in comp:
            root_by_switch[member] = root
        settled = {root: 0}
        root_cost_by_switch[root] = 0
        root_port_by_switch[root] = 0
        if len(comp) < 2:
            continue
        # Priority key: (path_cost, parent_mac, parent_id, parent_bp, child_bp, link_id, child_id)
        heap = []
        root_mac = engines[root].state.cfg.switch.base_mac
        for nxt, lid, cost, r_bp, n_bp in adj[root]:
            heapq.heappush(heap, (cost, root_mac, root, r_bp, n_bp, lid, nxt))
        while heap:
            dist, _, _, _, child_bp, lid, node = heapq.heappop(heap)
            if node in settled:
                continue
            settled[node] = dist
            root_cost_by_switch[node] = dist
            root_port_by_switch[node] = child_bp
            tree_links.add(lid)
            node_mac = engines[node].state.cfg.switch.base_mac
            for nxt, nxt_lid, cost, cur_bp, nxt_bp in adj[node]:
                if nxt not in settled:
                    heapq.heappush(heap, (dist + cost, node_mac, node, cur_bp, nxt_bp, nxt_lid, nxt))

    for lid, is_up in op_up.items():
        if lid not in stp_state:
            stp_state[lid] = "forwarding" if lid in tree_links else "blocking"

    switch_stp = {}
    for sid, eng in engines.items():
        root_sid = root_by_switch.get(sid, sid)
        switch_stp[sid] = {
            "designated_root_mac": engines[root_sid].state.cfg.switch.base_mac,
            "root_cost": root_cost_by_switch.get(sid, 0),
            "root_port": root_port_by_switch.get(sid, 0),
        }

    link_stp = {}
    for lid, link in links.items():
        path_cost = max(1, 20_000_000 // max(1, link.speed_mbps))
        eng_a = engines.get(link.a_switch_id)
        eng_b = engines.get(link.b_switch_id)
        if not op_up.get(lid) or eng_a is None or eng_b is None:
            link_stp[lid] = {"path_cost": path_cost}
            continue
        pa = eng_a.state.cfg.ports.get(link.a_port_id)
        pb = eng_b.state.cfg.ports.get(link.b_port_id)
        if pa is None or pb is None:
            link_stp[lid] = {"path_cost": path_cost}
            continue
        mac_a = eng_a.state.cfg.switch.base_mac
        mac_b = eng_b.state.cfg.switch.base_mac
        cost_a = root_cost_by_switch.get(link.a_switch_id, 0)
        cost_b = root_cost_by_switch.get(link.b_switch_id, 0)
        if (cost_a, mac_a, pa.bridge_port) <= (cost_b, mac_b, pb.bridge_port):
            desig_cost, desig_mac, desig_port = cost_a, mac_a, pa.bridge_port
        else:
            desig_cost, desig_mac, desig_port = cost_b, mac_b, pb.bridge_port
        link_stp[lid] = {
            "path_cost": path_cost,
            "designated_cost": desig_cost,
            "designated_bridge_mac": desig_mac,
            "designated_port": desig_port,
        }

    return op_up, stp_state, root_by_switch, switch_stp, link_stp


def compute_stp(engines, links, *, down_switches=frozenset()):
    """Compute operational status and deterministic loop-free spanning tree states.

    Returns (op_up_by_link, stp_state_by_link, root_by_switch).
    stp_state is 'forwarding', 'blocking', or 'down'.
    """
    op_up, stp_state, root_by_switch, _, _ = compute_stp_details(engines, links, down_switches=down_switches)
    return op_up, stp_state, root_by_switch


def _default_snmp_listen_host(management_ip: str | None, fallback_host: str) -> str:
    """Resolve default SNMP listen host for a new virtual switch.

    In Docker bridge containers (SWITCHLAB_SNMP_DEFAULT_HOST=0.0.0.0), keep 0.0.0.0
    so published host ports reach the container instead of binding an unavailable host IP
    or container loopback. In host-network or native runs, default to management_ip first.
    """
    default_host = (os.environ.get("SWITCHLAB_SNMP_DEFAULT_HOST") or "").strip() or fallback_host
    if default_host == "0.0.0.0":
        return default_host
    return management_ip or default_host


def _default_coa_listen_host(management_ip: str | None, fallback_host: str) -> str:
    """Resolve default CoA/Disconnect listen host for a new virtual switch."""
    default_host = (os.environ.get("SWITCHLAB_COA_DEFAULT_HOST") or "").strip() or fallback_host
    if default_host == "0.0.0.0":
        return default_host
    return management_ip or default_host


def _check_catalog_profile(materials: dict[str, RadiusMaterial], profile) -> None:
    if profile is None:
        return
    trust = materials.get(profile.trust_id)
    if trust is None or trust.kind != "ca":
        configuration_error("Select an existing RADIUS trust bundle")
    if profile.client_identity_id is not None:
        identity = materials.get(profile.client_identity_id)
        if identity is None or identity.kind != "client":
            configuration_error("Select an existing client certificate or CSR")
    if profile.machine_client_identity_id is not None:
        machine_identity = materials.get(profile.machine_client_identity_id)
        if machine_identity is None or machine_identity.kind != "client":
            configuration_error("Select an existing client certificate or CSR")


def _check_catalog_ca(materials: dict[str, RadiusMaterial], ca: CertificateAuthority) -> None:
    if ca.tls_verify == "trust_bundle":
        trust = materials.get(ca.tls_trust_id or "")
        if trust is None or trust.kind != "ca":
            configuration_error("Select an existing CA trust bundle for TLS verification")


def _check_catalog_material_dependents(
    materials: dict[str, RadiusMaterial],
    templates: dict[str, SupplicantTemplate],
    endpoints: dict[str, Endpoint],
    material_id: str,
    certificate_authorities: dict[str, CertificateAuthority] | None = None,
    *,
    material_label: str | None = None,
) -> None:
    check_material_dependents(
        materials,
        templates,
        endpoints,
        material_id,
        certificate_authorities,
        material_label=material_label,
    )


class Topology:
    """Owns lab-wide state (clock, revisions, shared catalog, links, io_lock) and
    0..N equal peer virtual switches (Engine + SnmpAdapter) in one process."""

    CATALOG_ACTIONS = frozenset({
        "endpoint-create", "endpoint-edit", "endpoint-delete", "endpoint-clone",
        "source-supplicant-save",
        "radius-material-save", "radius-material-csr", "radius-material-complete-csr",
        "radius-material-enroll-csr", "radius-material-check-enrollment", "radius-material-delete",
        "ca-save", "ca-delete",
        "radius-template-save", "radius-template-delete",
    })

    _INTERNAL_SYNC_ACTIONS = frozenset({
        "sync-topology", "propagate-frames", "sync-shared-library",
        "pause", "resume", "advance", "advance-continue", "advance-cancel", "advance-fail",
    })

    def __init__(
        self,
        store: Store,
        *,
        initial_config: Configuration | None = None,
        seed_initial_switch: bool = True,
        default_port_count: int | None = None,
    ):
        self.store = store
        self.io_lock = asyncio.Lock()
        self.switch_order: list[str] = []
        self.engines: dict[str, Engine] = {}
        self.adapters: dict[str, SnmpAdapter] = {}
        self.links: dict[str, Link] = {}
        self.endpoints: dict[str, Endpoint] = {}
        self.materials: dict[str, RadiusMaterial] = {}
        self.templates: dict[str, SupplicantTemplate] = {}
        self.certificate_authorities: dict[str, CertificateAuthority] = {}
        self.paused: bool = False
        self.sim_ms: int = 0
        self.revision: int = 0
        self.configuration_revision: int = 0
        self.idempotency: dict[str, dict] = {}
        self.startup_warning: str | None = None
        self._last_stp: dict[str, str] = {}
        self._last_transit: dict[tuple[str, str], set[int]] = {}
        self._endpoint_arp_cache: dict[tuple, dict] = {}
        self._load_or_seed(
            initial_config=initial_config,
            seed_initial_switch=seed_initial_switch,
            default_port_count=default_port_count,
        )

    @property
    def storage_fault(self) -> str | None:
        return self.store.fault_reason or ("storage_closed" if self.store.closed else None)

    def require_storage(self):
        self.store.require_healthy()

    def storage_status(self) -> dict:
        fault = self.storage_fault
        return dict(healthy=not fault, reason=fault, snapshot="last_confirmed" if fault else "current")

    def _topology_kv(self, *, revision: int | None = None, configuration_revision: int | None = None,
                     paused: bool | None = None) -> dict:
        return {
            "schema_version": 2,
            "initialized": True,
            "switches": list(self.switch_order),
            "links": {lid: link.model_dump(mode="json") for lid, link in self.links.items()},
            "paused": bool(self.paused if paused is None else paused),
            "revision": int(self.revision if revision is None else revision),
            "configuration_revision": int(
                self.configuration_revision if configuration_revision is None else configuration_revision
            ),
        }

    def _catalog_kv(self, *, endpoints=None, materials=None, templates=None, certificate_authorities=None) -> dict:
        eps = self.endpoints if endpoints is None else endpoints
        mats = self.materials if materials is None else materials
        tpls = self.templates if templates is None else templates
        cas = self.certificate_authorities if certificate_authorities is None else certificate_authorities
        return {
            "endpoints": {k: v.model_dump(mode="json") for k, v in eps.items()},
            "materials": {k: v.model_dump(mode="json") for k, v in mats.items()},
            "templates": {k: v.model_dump(mode="json") for k, v in tpls.items()},
            "certificate_authorities": {k: v.model_dump(mode="json") for k, v in cas.items()},
        }

    def _engine_commit_extra_kv(self, state, durable: bool, action: str) -> dict | None:
        if action in self._INTERNAL_SYNC_ACTIONS:
            return None
        return {
            "topology": self._topology_kv(
                revision=max(self.revision, state.revision),
                configuration_revision=max(self.configuration_revision, state.configuration_revision),
            )
        }

    def _attach_engine_hooks(self, eng: Engine, adapter: SnmpAdapter) -> None:
        eng._on_commit_extra_kv = self._engine_commit_extra_kv
        adapter._on_set_commit = lambda _eng=eng: self._on_snmp_set_commit(_eng)

    def _sync_revisions_to_engines(self) -> None:
        for eng in self.engines.values():
            eng.state.revision = self.revision
            eng.state.configuration_revision = self.configuration_revision

    def _sync_revisions_from(self, eng: Engine) -> None:
        self.revision = max(self.revision, eng.state.revision)
        self.configuration_revision = max(self.configuration_revision, eng.state.configuration_revision)
        self._sync_revisions_to_engines()

    def _on_snmp_set_commit(self, eng: Engine):
        self._sync_revisions_from(eng)
        return self.reconcile_topology()

    _V1_ROOT_SWITCH_KV_KEYS = (
        "configuration_format",
        "lab_configuration",
        "startup_configuration",
        "startup_revision",
        "configuration",
        "configuration_revision",
        "revision",
        "idempotency",
        "outbox",
        "radius_accounting_outbox",
        "radius_accounting_sequence",
        "radius_accounting_drops",
        "radius_sender_generations",
        "radius_replay_high_water",
        "engine_identity",
        "engine_boots",
    )

    def _migrate_v1_store_if_needed(self, saved):
        """Migrate an existing v1 SQLite database (single- or multi-switch) in-place to v2 peer storage."""
        if saved is not None:
            if not isinstance(saved, dict) or saved.get("schema_version") != 1:
                return saved
            raw_switches = saved.get("switches", ["default"])
            if (not isinstance(raw_switches, list) or not raw_switches or raw_switches[0] != "default"
                    or len(set(raw_switches)) != len(raw_switches)
                    or any(not isinstance(sid, str) or not SWITCH_ID_RE.fullmatch(sid) for sid in raw_switches)):
                raise ValueError("Invalid stored topology metadata")
            raw_links = saved.get("links", {})
            if not isinstance(raw_links, dict):
                raise ValueError("Invalid stored topology metadata")
        else:
            if self.store.configuration_format() is None and self.store.get("configuration") is None:
                return None
            raw_switches = ["default"]
            raw_links = {}

        default_cfg = self.store.load()
        if default_cfg is None:
            raise ValueError("Invalid stored topology metadata")
        if getattr(self.store, "startup_warning", None) and not self.startup_warning:
            self.startup_warning = self.store.startup_warning

        secondary_ids = [sid for sid in raw_switches[1:]]
        occupied = set(secondary_ids)
        target_default_id = "sw-1"
        idx = 2
        while target_default_id in occupied:
            target_default_id = f"sw-{idx}"
            idx += 1

        loaded_cfgs: list[tuple[str, Configuration]] = [(target_default_id, default_cfg)]
        for sid in secondary_ids:
            scoped = self.store.scoped(sid)
            cfg = scoped.load()
            if cfg is None:
                continue
            if getattr(scoped, "startup_warning", None) and not self.startup_warning:
                self.startup_warning = scoped.startup_warning
            loaded_cfgs.append((sid, cfg))

        merged_materials: dict[str, RadiusMaterial] = {}
        merged_templates: dict[str, SupplicantTemplate] = {}
        merged_endpoints: dict[str, Endpoint] = {}
        merged_cas: dict[str, CertificateAuthority] = {}
        for _, cfg in loaded_cfgs:
            for mid, mat in cfg.radius.materials.items():
                merged_materials.setdefault(mid, copy.deepcopy(mat))
            for tid, tpl in cfg.radius.templates.items():
                merged_templates.setdefault(tid, copy.deepcopy(tpl))
            for cid, ca in cfg.radius.certificate_authorities.items():
                merged_cas.setdefault(cid, copy.deepcopy(ca))
            for eid, ep in cfg.endpoints.items():
                merged_endpoints.setdefault(eid, copy.deepcopy(ep))

        migrated_links = {}
        for lid, raw_link in raw_links.items():
            if not isinstance(raw_link, dict):
                continue
            link_copy = dict(raw_link)
            if link_copy.get("a_switch_id") == "default":
                link_copy["a_switch_id"] = target_default_id
            if link_copy.get("b_switch_id") == "default":
                link_copy["b_switch_id"] = target_default_id
            migrated_links[lid] = link_copy

        present_switches = [sid for sid, _ in loaded_cfgs]
        migrated_topology = {
            "schema_version": 2,
            "initialized": True,
            "switches": present_switches,
            "links": migrated_links,
            "paused": bool(default_cfg.paused),
            "revision": max(1, int(self.store.get("revision") or 1)),
            "configuration_revision": max(1, int(self.store.get("configuration_revision") or 1)),
        }
        migrated_catalog = {
            "endpoints": {k: v.model_dump(mode="json") for k, v in merged_endpoints.items()},
            "materials": {k: v.model_dump(mode="json") for k, v in merged_materials.items()},
            "templates": {k: v.model_dump(mode="json") for k, v in merged_templates.items()},
            "certificate_authorities": {k: v.model_dump(mode="json") for k, v in merged_cas.items()},
        }

        with self.store.transaction():
            for key in self._V1_ROOT_SWITCH_KV_KEYS:
                row = self.store.db.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
                if row is not None:
                    self.store.db.execute(
                        "INSERT OR REPLACE INTO kv VALUES (?, ?)",
                        (f"sw:{target_default_id}:{key}", row[0]),
                    )
                    self.store.db.execute("DELETE FROM kv WHERE key = ?", (key,))
            self.store.db.execute(
                "INSERT OR IGNORE INTO switch_events (switch_id, id, data) SELECT ?, id, data FROM events",
                (target_default_id,),
            )
            self.store.db.execute("DELETE FROM events")
            self.store.db.execute(
                "INSERT OR IGNORE INTO switch_radius_das (switch_id, fingerprint, value) "
                "SELECT ?, fingerprint, value FROM radius_das",
                (target_default_id,),
            )
            self.store.db.execute("DELETE FROM radius_das")
            self.store.put("lab_catalog", migrated_catalog)
            self.store.put("lab_idempotency", {})
            self.store.put("topology", migrated_topology)

        self.store._format_v2 = False
        self.store._committed_kv.clear()
        self.store.last_event = 0
        return migrated_topology

    def _load_or_seed(self, *, initial_config: Configuration | None, seed_initial_switch: bool,
                      default_port_count: int | None):
        saved = self._migrate_v1_store_if_needed(self.store.get("topology"))
        if saved is not None:
            if not isinstance(saved, dict) or saved.get("schema_version") != 2 or saved.get("initialized") is not True:
                raise ValueError("Invalid stored topology metadata")
            self.paused = bool(saved.get("paused", False))
            self.revision = int(saved.get("revision", 0))
            self.configuration_revision = int(saved.get("configuration_revision", 0))
            self.idempotency = self.store.get("lab_idempotency", {}) or {}
            for item in self.idempotency.values():
                op = item.get("result", {}).get("advance")
                if op and op.get("status") == "waiting":
                    op.update(status="interrupted-on-boot", waiting_reason=None)

            raw_catalog = self.store.get("lab_catalog") or {}
            if not isinstance(raw_catalog, dict):
                raise ValueError("Invalid stored lab catalog")
            self.materials = {k: RadiusMaterial.model_validate(v) for k, v in raw_catalog.get("materials", {}).items()}
            self.templates = {k: SupplicantTemplate.model_validate(v) for k, v in raw_catalog.get("templates", {}).items()}
            self.endpoints = {k: Endpoint.model_validate(v) for k, v in raw_catalog.get("endpoints", {}).items()}
            self.certificate_authorities = {
                k: CertificateAuthority.model_validate(v)
                for k, v in raw_catalog.get("certificate_authorities", {}).items()
            }
            for tpl in self.templates.values():
                _check_catalog_profile(self.materials, tpl.profile)
            for ep in self.endpoints.values():
                for src in ep.sources:
                    _check_catalog_profile(self.materials, src.supplicant)
            for ca in self.certificate_authorities.values():
                _check_catalog_ca(self.materials, ca)

            switches = saved.get("switches", [])
            if not isinstance(switches, list):
                raise ValueError("Invalid stored switch list")
            for sid in switches:
                if not isinstance(sid, str) or not SWITCH_ID_RE.fullmatch(sid) or sid in self.engines:
                    raise ValueError(f"Invalid stored switch ID: {sid!r}")
                scoped = self.store.scoped(sid)
                cfg = scoped.load()
                if cfg is None:
                    continue
                if getattr(scoped, "startup_warning", None) and not self.startup_warning:
                    self.startup_warning = scoped.startup_warning
                cfg.paused = self.paused
                cfg.endpoints = copy.deepcopy(self.endpoints)
                cfg.radius.materials = copy.deepcopy(self.materials)
                cfg.radius.templates = copy.deepcopy(self.templates)
                cfg.radius.certificate_authorities = copy.deepcopy(self.certificate_authorities)
                cfg.attachments = {eid: pid for eid, pid in cfg.attachments.items()
                                   if eid in self.endpoints and pid in cfg.ports}
                eng = Engine(cfg, scoped)
                eng.state.sim_ms = self.sim_ms
                adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock)
                self._attach_engine_hooks(eng, adapter)
                self.switch_order.append(sid)
                self.engines[sid] = eng
                self.adapters[sid] = adapter

            raw_links = saved.get("links", {})
            if not isinstance(raw_links, dict):
                raise ValueError("Invalid stored links")
            for lid, raw in raw_links.items():
                link = Link.model_validate(raw)
                if (link.id == lid and link.a_switch_id in self.engines and link.b_switch_id in self.engines
                        and link.a_port_id in self.engines[link.a_switch_id].state.cfg.ports
                        and link.b_port_id in self.engines[link.b_switch_id].state.cfg.ports):
                    self.links[lid] = link

            self.revision = max(self.revision, max((e.state.revision for e in self.engines.values()), default=0)) + 1
            self.configuration_revision = max(
                self.configuration_revision,
                max((e.state.configuration_revision for e in self.engines.values()), default=0),
            ) + 1
            self._sync_revisions_to_engines()
            with self.store.transaction():
                self.store.put("topology", self._topology_kv())
                self.store.put("lab_idempotency", self.idempotency)
            return

        # Genuinely fresh / uninitialized database: seed initial 1 peer switch (unless disabled).
        if seed_initial_switch:
            if initial_config is not None:
                cfg = initial_config.model_copy(deep=True)
            else:
                port_count = default_port_count if default_port_count is not None else int(os.environ.get("SWITCHLAB_PORT_COUNT", "24"))
                cfg = initial_configuration(port_count)
                cfg.switch.name = "Switch 1"
                cfg.switch.base_mac = random_switch_base_mac()
                cfg.snmp = SnmpSettings(host=os.environ.get("SWITCHLAB_SNMP_DEFAULT_HOST") or cfg.snmp.host)
                if coa_host := os.environ.get("SWITCHLAB_COA_DEFAULT_HOST"):
                    dynamic = cfg.radius.dynamic_authorization
                    cfg.radius.dynamic_authorization = type(dynamic).model_validate({**dynamic.model_dump(), "host": coa_host})
            overlay = os.environ.get("SWITCHLAB_CONFIG")
            if overlay:
                raw = json.loads(Path(overlay).read_text())
                merged = cfg.model_dump(mode="json")
                if "identity" in raw:
                    merged["switch"]["identity"].update(raw["identity"])
                if "snmp" in raw:
                    merged["snmp"].update(raw["snmp"])
                try:
                    cfg = Configuration.model_validate(merged)
                except ValidationError:
                    self.startup_warning = "Invalid startup configuration; SNMP remains disabled. Repair settings."
            self.paused = bool(cfg.paused)
            self.endpoints = copy.deepcopy(cfg.endpoints)
            self.materials = copy.deepcopy(cfg.radius.materials)
            self.templates = copy.deepcopy(cfg.radius.templates)
            self.certificate_authorities = copy.deepcopy(cfg.radius.certificate_authorities)
            sid = "sw-1"
            scoped = self.store.scoped(sid)
            eng = Engine(cfg, scoped)
            eng.state.sim_ms = self.sim_ms
            adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock)
            self._attach_engine_hooks(eng, adapter)
            self.switch_order = [sid]
            self.engines[sid] = eng
            self.adapters[sid] = adapter
            self.revision = eng.state.revision
            self.configuration_revision = eng.state.configuration_revision
        else:
            self.revision = 1
            self.configuration_revision = 1

        with self.store.transaction():
            self.store.put("topology", self._topology_kv())
            self.store.put("lab_catalog", self._catalog_kv())
            self.store.put("lab_idempotency", self.idempotency)

    def _persist_topology(self):
        with self.store.transaction():
            self.store.put("topology", self._topology_kv())

    def _powered_off_switches(self) -> frozenset[str]:
        return frozenset(sid for sid, eng in self.engines.items() if not eng.state.cfg.switch.powered_on)

    def _all_occupied_ips(self, endpoints: dict[str, Endpoint] | None = None) -> set[str]:
        used: set[str] = set()
        for eng in self.engines.values():
            for iface in switch_l3_interfaces(eng.state.cfg):
                used.add(iface["ip_address"])
        for ep in (self.endpoints if endpoints is None else endpoints).values():
            for src in ep.sources:
                if src.ip_address:
                    used.add(src.ip_address)
        return used

    def resolve_switch_id(self, switch_id: str | None = None) -> str:
        if switch_id is not None:
            require(switch_id in self.engines, "Switch not found", 404)
            return switch_id
        require(bool(self.switch_order), "No switches configured; add a switch first", 404)
        return self.switch_order[0]

    def get_engine(self, switch_id: str | None = None) -> Engine:
        sid = self.resolve_switch_id(switch_id)
        return self.engines[sid]

    def get_adapter(self, switch_id: str | None = None) -> SnmpAdapter:
        sid = self.resolve_switch_id(switch_id)
        return self.adapters[sid]

    def _next_switch_id(self) -> str:
        n = 1
        while f"sw-{n}" in self.engines:
            n += 1
        return f"sw-{n}"

    def _next_base_mac(self, port_count: int = 8) -> str:
        occupied = set()
        for eng in self.engines.values():
            base = eng.state.cfg.switch.base_mac
            occupied.add(base.lower())
            max_bp = max(256, eng.state.cfg.switch.next_bridge_port)
            for p in eng.state.cfg.ports.values():
                occupied.add(port_mac(base, p.bridge_port))
            for bp in range(1, max_bp + 1):
                occupied.add(port_mac(base, bp))
        return random_switch_base_mac(occupied, block_size=max(256, port_count))

    def _next_switch_name(self) -> str:
        used = {eng.state.cfg.switch.name for eng in self.engines.values()}
        n = 1
        while f"Switch {n}" in used:
            n += 1
        return f"Switch {n}"

    def check_lab_revision(self, expected=None, expected_config=None) -> None:
        require(expected is None or expected == self.revision, "Stale state revision; reload and retry")
        require(expected_config is None or expected_config == self.configuration_revision,
                "Configuration changed while editing; reload and retry")

    def active_advance_status(self) -> dict | None:
        for sid in self.switch_order:
            status = self.engines[sid].advance_status()
            if status and status.get("status") == "waiting":
                return status
        for sid in self.switch_order:
            status = self.engines[sid].advance_status()
            if status:
                return status
        return None

    async def reconcile_all_adapters(self):
        for sid in list(self.switch_order):
            await self.adapters[sid]._reconcile()
            await self.engines[sid].dynamic.reconcile()

    async def initialize_runtime(self):
        """Reconcile initial links/LLDP on boot and start all enabled SNMP/CoA listeners."""
        if self.links:
            await self.reconcile_topology(boot=True)
        for sid in list(self.switch_order):
            await self.adapters[sid].reconcile()
            await self.engines[sid].dynamic.reconcile()

    async def reconcile_topology(self, *, boot=False, down_switches=frozenset(), propagate_existing=True):
        """Synchronize coupled link carrier, deterministic STP, LLDP neighbors, and FDB."""
        if not self.switch_order:
            if self.links:
                self.links.clear()
                self._persist_topology()
            self._last_stp.clear()
            self._last_transit.clear()
            self._endpoint_arp_cache.clear()
            return

        if len(self.switch_order) == 1 and not self.links and not self._last_stp and not self._last_transit:
            sole = self.engines[self.switch_order[0]]
            if not sole.state.link_peers and not sole.state.stp_state:
                return

        # Prune any links whose switch or port disappeared.
        stale_links = [
            lid for lid, link in self.links.items()
            if (link.a_switch_id not in self.engines or link.b_switch_id not in self.engines
                or link.a_port_id not in self.engines[link.a_switch_id].state.cfg.ports
                or link.b_port_id not in self.engines[link.b_switch_id].state.cfg.ports)
        ]
        if stale_links:
            for lid in stale_links:
                del self.links[lid]
            self._persist_topology()

        effective_down = self._powered_off_switches() | set(down_switches)
        op_up, stp_state, _, switch_stp, link_stp = compute_stp_details(self.engines, self.links, down_switches=effective_down)
        desired_by_switch: dict[str, dict[str, dict]] = {sid: {} for sid in self.switch_order}
        flush_ports_by_switch: dict[str, set[str]] = defaultdict(set)
        flush_vlans_by_switch: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        new_transit: dict[tuple[str, str], set[int]] = {}
        newly_forwarding = False
        expanded_transit = False

        for lid, link in self.links.items():
            st = stp_state[lid]
            prev_st = self._last_stp.get(lid)
            both_up = op_up[lid]
            lstp = link_stp[lid]
            if st == "forwarding" and prev_st != "forwarding":
                newly_forwarding = True
            for (loc_sid, loc_pid, peer_sid, peer_pid) in (
                (link.a_switch_id, link.a_port_id, link.b_switch_id, link.b_port_id),
                (link.b_switch_id, link.b_port_id, link.a_switch_id, link.a_port_id),
            ):
                loc_cfg = self.engines[loc_sid].state.cfg
                peer_cfg = self.engines[peer_sid].state.cfg
                loc_port = loc_cfg.ports[loc_pid]
                peer_port = peer_cfg.ports[peer_pid]
                lldp_rx = (
                    both_up
                    and loc_cfg.switch.lldp_enabled
                    and loc_port.lldp_mode in ("txAndRx", "rxOnly")
                    and peer_cfg.switch.lldp_enabled
                    and peer_port.lldp_mode in ("txAndRx", "txOnly")
                )
                neighbor = None
                if lldp_rx:
                    subtype_code, port_id_bytes, port_id_display = resolve_lldp_port_id(peer_cfg, peer_port)
                    tlvs = peer_port.lldp_tx_tlvs
                    vlan_names = (
                        [
                            {"vid": vid, "name": peer_cfg.vlans[vid].name or f"VLAN{vid:04d}"}
                            for vid in sorted(peer_port.admitted)
                            if vid in peer_cfg.vlans and vid not in peer_port.forbidden
                        ]
                        if tlvs.vlan_name
                        else []
                    )
                    neighbor = {
                        "chassis_mac": peer_cfg.switch.base_mac,
                        "port_id_subtype": peer_port.lldp_port_id_subtype,
                        "port_id_subtype_code": subtype_code,
                        "port_id": port_id_display,
                        "port_id_hex": port_id_bytes.hex(),
                        "port_name": port_id_display,
                        "port_desc": resolve_lldp_port_desc(peer_port) if tlvs.port_desc else "",
                        "sys_name": peer_cfg.switch.name if tlvs.sys_name else "",
                        "sys_descr": peer_cfg.switch.identity.sys_descr if tlvs.sys_desc else "",
                        "sys_cap_supported": ["bridge"] if tlvs.sys_cap else [],
                        "sys_cap_enabled": ["bridge"] if tlvs.sys_cap else [],
                        "management_ip": effective_management_ip(peer_cfg) if tlvs.mgmt_addr else None,
                        "port_vlan_id": peer_port.pvid if tlvs.port_vlan else None,
                        "vlan_names": vlan_names,
                        "max_frame_size": min(peer_port.mtu + 18, 65535) if tlvs.max_frame_size else None,
                    }
                peer_entry = {
                    "link_id": lid,
                    "peer_switch_id": peer_sid,
                    "peer_switch_name": peer_cfg.switch.name,
                    "peer_port_id": peer_pid,
                    "peer_port_name": peer_port.name,
                    "link_admin_up": link.admin_up,
                    "peer_admin_up": peer_port.admin_up,
                    "peer_forced_down": peer_port.forced_down,
                    "peer_switch_up": peer_sid not in effective_down,
                    "speed_mbps": link.speed_mbps,
                    "stp_state": st,
                    "stp_blocked": st == "blocking",
                    "stp_path_cost": lstp["path_cost"],
                    "lldp_neighbor": neighbor,
                }
                if "designated_bridge_mac" in lstp:
                    peer_entry["stp_designated_cost"] = lstp["designated_cost"]
                    peer_entry["stp_designated_bridge_mac"] = lstp["designated_bridge_mac"]
                    peer_entry["stp_designated_port"] = lstp["designated_port"]
                desired_by_switch[loc_sid][loc_pid] = peer_entry
                if prev_st == "forwarding" and st != "forwarding":
                    flush_ports_by_switch[loc_sid].add(loc_pid)
                if st == "forwarding":
                    tv = _transit_vlans(peer_cfg, peer_port, loc_cfg, loc_port)
                    new_transit[(loc_sid, loc_pid)] = tv
                    old_tv = self._last_transit.get((loc_sid, loc_pid))
                    if old_tv is not None:
                        removed = old_tv - tv
                        if removed:
                            flush_vlans_by_switch[loc_sid][loc_pid].update(removed)
                        if tv - old_tv:
                            expanded_transit = True

        topology_changed = (stp_state != self._last_stp) or (new_transit != self._last_transit)
        if topology_changed:
            self._endpoint_arp_cache.clear()

        for sid in self.switch_order:
            eng = self.engines[sid]
            desired = desired_by_switch[sid]
            desired_stp = switch_stp[sid] if sid not in effective_down else {}
            f_ports = sorted(flush_ports_by_switch.get(sid, ()))
            f_vlans = {pid: sorted(vids) for pid, vids in flush_vlans_by_switch.get(sid, {}).items() if vids}
            stp_same = _stp_summary_equal(desired_stp, eng.state.stp_state) if (desired or eng.state.stp_state) else True
            if not _link_peer_equal(desired, eng.state.link_peers) or not stp_same or f_ports or f_vlans:
                await eng.execute(
                    "sync-topology",
                    {
                        "link_peers": desired,
                        "stp": desired_stp,
                        "flush_ports": f_ports,
                        "flush_port_vlans": f_vlans,
                        "boot": boot,
                    },
                )
                eng.state.revision = self.revision
                eng.state.configuration_revision = self.configuration_revision

        self._last_stp = stp_state
        self._last_transit = new_transit

        if propagate_existing and not boot and not flush_ports_by_switch and (newly_forwarding or expanded_transit) and self.links:
            local_entries = []
            for sid in self.switch_order:
                st = self.engines[sid].state
                if not st.cfg.switch.powered_on:
                    continue
                targeted_macs = {
                    (st.cfg.attachments[eid], src.mac)
                    for eid, ep in st.cfg.endpoints.items()
                    if eid in st.cfg.attachments
                    for src in ep.sources
                    if src.target_ip
                }
                for row in st.fdb.values():
                    if row["port_id"] in st.link_peers or row["expires_at_ms"] <= st.sim_ms:
                        continue
                    if (row["port_id"], row["mac"]) in targeted_macs:
                        continue
                    local_entries.append((row["last_seen_ms"], sid, row["port_id"], row["mac"], row["vid"], 0, None, None, None, None))
            if local_entries:
                await self._process_emitted(local_entries, count_traffic=False)

    def _shared_library_payload(self, *, changed_endpoints=(), restart_supplicant=None, event=None) -> dict:
        return {
            "endpoints": {k: v.model_dump(mode="json") for k, v in self.endpoints.items()},
            "materials": {k: v.model_dump(mode="json") for k, v in self.materials.items()},
            "templates": {k: v.model_dump(mode="json") for k, v in self.templates.items()},
            "certificate_authorities": {k: v.model_dump(mode="json") for k, v in self.certificate_authorities.items()},
            "changed_endpoints": list(changed_endpoints),
            "restart_supplicant": list(restart_supplicant) if restart_supplicant else None,
            "event": event,
        }

    def _source_vid_hint(self, src_dict: dict, eid: str | None = None) -> int:
        tag = src_dict.get("tag", "untagged")
        if tag == "untagged":
            if eid:
                for sid in self.switch_order:
                    cfg = self.engines[sid].state.cfg
                    pid = cfg.attachments.get(eid)
                    if pid and pid in cfg.ports:
                        return cfg.ports[pid].pvid
            return 1
        try:
            return int(tag)
        except (TypeError, ValueError):
            return 1

    def _check_lab_endpoint_capacity(self, endpoints: dict[str, Endpoint]) -> None:
        max_ep = min((eng.state.cfg.switch.endpoint_limit for eng in self.engines.values()), default=LAB_ENDPOINT_LIMIT)
        require(len(endpoints) <= min(LAB_ENDPOINT_LIMIT, max_ep), "Endpoint capacity reached", 429)

    def _check_lab_source_capacity(self, endpoints: dict[str, Endpoint]) -> None:
        max_src = min((eng.state.cfg.switch.source_limit for eng in self.engines.values()), default=LAB_SOURCE_LIMIT)
        require(sum(len(e.sources) for e in endpoints.values()) <= min(LAB_SOURCE_LIMIT, max_src),
                "Source capacity reached", 429)

    async def execute_catalog(
        self,
        action: str,
        payload: dict,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        """Execute a lab-level catalog mutation (endpoints, RADIUS materials/CSRs, supplicant templates).
        Works identically with 0, 1, or N switches."""
        self.require_storage()
        signature = hashlib.sha256(json.dumps([action, payload], sort_keys=True).encode()).hexdigest() if key else None
        if key and key in self.idempotency:
            prior = self.idempotency[key]
            require(prior["signature"] == signature, "Idempotency key was used for another command")
            return prior["result"]
        self.check_lab_revision(expected, expected_config)

        endpoints = copy.deepcopy(self.endpoints)
        materials = copy.deepcopy(self.materials)
        templates = copy.deepcopy(self.templates)
        cas = copy.deepcopy(self.certificate_authorities)
        changed_endpoints: list[str] = []
        restart_supplicant = None
        event_info: dict | None = None
        action_result: dict | None = None

        def get_item(collection, ident):
            require(ident in collection, "Resource not found", 404)
            return collection[ident]

        if action == "endpoint-create":
            ep_in = copy.deepcopy(payload)
            used = self._all_occupied_ips(endpoints)
            for src_dict in ep_in.get("sources") or []:
                if isinstance(src_dict, dict):
                    if "ip_address" not in src_dict:
                        ip = allocate_lab_ip(self._source_vid_hint(src_dict), used)
                        src_dict["ip_address"] = ip
                        used.add(ip)
                    elif src_dict.get("ip_address"):
                        used.add(str(src_dict["ip_address"]).strip())
            ep = Endpoint.model_validate(ep_in)
            require(ep.id not in endpoints, "Endpoint ID already exists")
            endpoints[ep.id] = ep
            for src in ep.sources:
                _check_catalog_profile(materials, src.supplicant)
            self._check_lab_endpoint_capacity(endpoints)
            self._check_lab_source_capacity(endpoints)
            changed_endpoints.append(ep.id)
            event_info = {"kind": "endpoint-created", "details": {"endpoint_id": ep.id, "endpoint_name": ep.name}}
            action_result = {"id": ep.id}

        elif action == "endpoint-edit":
            eid = payload["id"]
            ep = get_item(endpoints, eid)
            patch = copy.deepcopy(payload["patch"])
            require(not set(patch) - {"name", "metadata", "active", "sources"}, "Unsupported endpoint field", 422)
            if "sources" in patch:
                saved = {src.id: src for src in ep.sources}
                used = self._all_occupied_ips(endpoints)
                merged_sources = []
                for source in patch["sources"]:
                    src_copy = dict(source)
                    prev = saved.get(src_copy.get("id"))
                    if prev is not None:
                        if "supplicant" not in src_copy:
                            src_copy["supplicant"] = prev.supplicant.model_dump() if prev.supplicant else None
                        if "ip_address" not in src_copy:
                            src_copy["ip_address"] = prev.ip_address
                        if "target_ip" not in src_copy:
                            src_copy["target_ip"] = None if not src_copy.get("ip_address") else prev.target_ip
                    else:
                        if "ip_address" not in src_copy:
                            ip = allocate_lab_ip(self._source_vid_hint(src_copy, eid), used)
                            src_copy["ip_address"] = ip
                            used.add(ip)
                    if src_copy.get("ip_address"):
                        used.add(str(src_copy["ip_address"]).strip())
                    merged_sources.append(src_copy)
                patch["sources"] = merged_sources
            updated = Endpoint.model_validate({**ep.model_dump(), **patch, "revision": ep.revision + 1})
            endpoints[eid] = updated
            if "sources" in patch:
                for src in updated.sources:
                    _check_catalog_profile(materials, src.supplicant)
                self._check_lab_source_capacity(endpoints)
            if {"sources", "active"} & patch.keys():
                changed_endpoints.append(eid)
            event_info = {"kind": "endpoint-edit", "details": {"endpoint_id": eid, "endpoint_name": updated.name}}
            action_result = {"id": eid}

        elif action == "endpoint-delete":
            eid = payload["id"]
            ep = get_item(endpoints, eid)
            for sid in self.switch_order:
                cfg = self.engines[sid].state.cfg
                if eid in cfg.attachments:
                    pid = cfg.attachments[eid]
                    pname = cfg.ports[pid].name if pid in cfg.ports else pid
                    msg = (
                        f"Disconnect the endpoint from {cfg.switch.name} ({pname}) before deleting it"
                        if len(self.switch_order) > 1
                        else "Disconnect the endpoint before deleting it"
                    )
                    require(False, msg)
            del endpoints[eid]
            changed_endpoints.append(eid)
            event_info = {"kind": "endpoint-delete", "details": {"endpoint_id": eid, "endpoint_name": ep.name}}
            action_result = {"id": eid}

        elif action == "endpoint-clone":
            eid = payload["id"]
            ep = get_item(endpoints, eid)
            clone = ep.model_dump()
            clone.update(id=uid(), name=payload.get("name") or ep.name + " copy", revision=0)
            used = self._all_occupied_ips(endpoints)
            for src in clone["sources"]:
                src["id"] = uid()
                if not payload.get("preserve_macs", False):
                    src["mac"] = "02:" + bytes.fromhex(uid().replace("-", "")[:10]).hex(":")
                if src.get("ip_address"):
                    new_ip = allocate_lab_ip(self._source_vid_hint(src, eid), used)
                    src["ip_address"] = new_ip
                    used.add(new_ip)
            cloned_ep = Endpoint.model_validate(clone)
            endpoints[cloned_ep.id] = cloned_ep
            for src in cloned_ep.sources:
                _check_catalog_profile(materials, src.supplicant)
            self._check_lab_endpoint_capacity(endpoints)
            self._check_lab_source_capacity(endpoints)
            changed_endpoints.append(cloned_ep.id)
            event_info = {"kind": "endpoint-created", "details": {"endpoint_id": cloned_ep.id, "endpoint_name": cloned_ep.name}}
            action_result = {"id": cloned_ep.id}

        elif action == "source-supplicant-save":
            eid = payload["id"]
            ep = get_item(endpoints, eid)
            src = next((s for s in ep.sources if s.id == payload["source_id"]), None)
            require(src is not None, "Source not found", 404)
            previous = src.supplicant
            if payload.get("template_id") is not None:
                previous = get_item(templates, payload["template_id"]).profile.model_copy(deep=True)
                require(payload.get("profile", {}) is not None, "A template copy cannot also clear the profile", 422)
            else:
                require("profile" in payload, "Supply a profile or a template", 422)
            src.supplicant = merge_supplicant(previous, payload.get("profile", {}))
            _check_catalog_profile(materials, src.supplicant)
            ep.revision += 1
            changed_endpoints.append(eid)
            if payload.get("restart"):
                restart_supplicant = (eid, src.id)
            event_info = {
                "kind": "source-supplicant-save",
                "details": {"endpoint_id": eid, "endpoint_name": ep.name, "source_id": src.id, "source_mac": src.mac},
            }
            action_result = {"source_id": src.id}

        elif action == "radius-material-csr":
            fields = dict(payload)
            record = RadiusMaterial.model_validate({**fields, "kind": "client", "certificate": None})
            materials[record.id] = record
            require(len(materials) <= LAB_MATERIAL_LIMIT, "At most 128 RADIUS materials", 422)
            ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record), **ep_extra},
            }
            action_result = {
                "id": record.id,
                "label": record.label,
                "kind": record.kind,
                "status": "pending_csr",
                "csr": record.csr,
                "subject": record.csr_subject,
                "csr_subject": record.csr_subject,
                "key_type": record.key_type,
                "endpoint_id": record.endpoint_id,
            }

        elif action == "radius-material-complete-csr":
            previous = get_item(materials, payload["id"])
            require(previous.kind == "client", "Only client certificates or pending CSRs can import a signed certificate", 422)
            require(bool(previous.private_key), "No stored private key for this record", 422)
            try:
                key_spki = private_key_spki(previous.private_key, previous.key_password)
            except Exception:
                require(False, "Stored private key could not be loaded", 422)
            try:
                normalized_pem, certs = parse_signed_certificate_bundle(
                    certificate=payload.get("certificate"),
                    certificate_der=payload.get("certificate_der"),
                    expected_public_key_spki=key_spki,
                )
            except ValueError as exc:
                require(False, str(exc), 422)
            matched = verify_certificate_matches_key(certs[0], previous.private_key, previous.key_password)
            require(matched, "Certificate public key does not match the stored private key", 422)
            actual_subject = certs[0].subject.rfc4514_string()[:512]
            record = RadiusMaterial.model_validate({
                **previous.model_dump(),
                "certificate": normalized_pem,
                "csr": None,
                "csr_subject": actual_subject,
                "enrollment_ca_id": None,
                "enrollment_request_id": None,
                "enrollment_template": None,
                "enrollment_status": None,
            })
            materials[record.id] = record
            changed_endpoints = [
                eid for eid, ep in endpoints.items()
                if any(src.supplicant and record.id in (src.supplicant.trust_id, src.supplicant.client_identity_id, src.supplicant.machine_client_identity_id) for src in ep.sources)
            ]
            ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record), **ep_extra},
            }
            action_result = {
                "id": record.id,
                "label": record.label,
                "kind": record.kind,
                "status": "ready",
                "subject": certs[0].subject.rfc4514_string(),
                "chain_length": len(certs),
                "endpoint_id": record.endpoint_id,
            }

        elif action == "radius-material-enroll-csr":
            outcome = payload.get("outcome")
            require(outcome in ("issued", "pending_approval"), "Invalid enrollment outcome", 422)
            existing_id = payload.get("id")
            if existing_id is not None:
                previous = get_item(materials, existing_id)
                require(previous.kind == "client" and bool(previous.private_key), "Only pending client CSRs can be enrolled", 422)
                require(bool(previous.csr) and not previous.certificate, "Certificate is already installed for this record", 422)
                if outcome == "issued":
                    try:
                        key_spki = private_key_spki(previous.private_key, previous.key_password)
                    except Exception:
                        require(False, "Stored private key could not be loaded", 422)
                    try:
                        normalized_pem, certs = parse_signed_certificate_bundle(
                            certificate=payload.get("certificate"),
                            expected_public_key_spki=key_spki,
                        )
                    except ValueError as exc:
                        require(False, str(exc), 422)
                    require(
                        verify_certificate_matches_key(certs[0], previous.private_key, previous.key_password),
                        "Certificate public key does not match the stored private key",
                        422,
                    )
                    actual_subject = certs[0].subject.rfc4514_string()[:512]
                    subject_warning = adcs_subject_override_warning(
                        issued_cert=certs[0],
                        csr_pem=previous.csr,
                        requested_subject=previous.csr_subject,
                        enrolling_as_override=bool(payload.get("enrolling_as_override")),
                    )
                    record = RadiusMaterial.model_validate({
                        **previous.model_dump(),
                        "certificate": normalized_pem,
                        "csr": None,
                        "csr_subject": actual_subject,
                        "enrollment_ca_id": None,
                        "enrollment_request_id": None,
                        "enrollment_template": None,
                        "enrollment_status": None,
                    })
                    materials[record.id] = record
                    changed_endpoints = [
                        eid for eid, ep in endpoints.items()
                        if any(src.supplicant and record.id in (src.supplicant.trust_id, src.supplicant.client_identity_id, src.supplicant.machine_client_identity_id) for src in ep.sources)
                    ]
                    ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
                    event_info = {
                        "kind": action,
                        "details": {"resource_id": record.id, "resource_label": event_resource_label(record), "enrollment_status": "issued", **ep_extra},
                    }
                    action_result = {
                        "id": record.id,
                        "label": record.label,
                        "kind": record.kind,
                        "status": "ready",
                        "enrollment_status": "issued",
                        "request_id": payload.get("request_id"),
                        "subject": actual_subject,
                        "subject_warning": subject_warning,
                        "chain_length": len(certs),
                        "endpoint_id": record.endpoint_id,
                    }
                else:
                    record = RadiusMaterial.model_validate({
                        **previous.model_dump(),
                        "enrollment_ca_id": payload.get("enrollment_ca_id"),
                        "enrollment_request_id": payload.get("enrollment_request_id"),
                        "enrollment_template": payload.get("enrollment_template"),
                        "enrollment_status": "pending_approval",
                    })
                    materials[record.id] = record
                    ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
                    event_info = {
                        "kind": action,
                        "details": {
                            "resource_id": record.id,
                            "resource_label": event_resource_label(record),
                            "enrollment_status": "pending_approval",
                            "request_id": record.enrollment_request_id,
                            **ep_extra,
                        },
                    }
                    action_result = {
                        "id": record.id,
                        "label": record.label,
                        "kind": record.kind,
                        "status": "pending_csr",
                        "enrollment_status": "pending_approval",
                        "enrollment_ca_id": record.enrollment_ca_id,
                        "enrollment_request_id": record.enrollment_request_id,
                        "enrollment_template": record.enrollment_template,
                        "csr": record.csr,
                        "subject": record.csr_subject,
                        "csr_subject": record.csr_subject,
                        "key_type": record.key_type,
                        "endpoint_id": record.endpoint_id,
                    }
            else:
                if outcome == "issued":
                    try:
                        key_spki = private_key_spki(payload["private_key"])
                        normalized_pem, certs = parse_signed_certificate_bundle(
                            certificate=payload.get("certificate"),
                            expected_public_key_spki=key_spki,
                        )
                    except (KeyError, ValueError) as exc:
                        require(False, str(exc), 422)
                    require(
                        verify_certificate_matches_key(certs[0], payload["private_key"]),
                        "Certificate public key does not match the generated private key",
                        422,
                    )
                    actual_subject = certs[0].subject.rfc4514_string()[:512]
                    subject_warning = adcs_subject_override_warning(
                        issued_cert=certs[0],
                        csr_pem=payload.get("csr"),
                        requested_subject=payload.get("csr_subject"),
                        enrolling_as_override=bool(payload.get("enrolling_as_override")),
                    )
                    record = RadiusMaterial.model_validate({
                        "label": payload["label"],
                        "kind": "client",
                        "certificate": normalized_pem,
                        "private_key": payload["private_key"],
                        "csr": None,
                        "csr_subject": actual_subject,
                        "key_type": payload.get("key_type"),
                        "endpoint_id": payload.get("endpoint_id"),
                    })
                    materials[record.id] = record
                    require(len(materials) <= LAB_MATERIAL_LIMIT, "At most 128 RADIUS materials", 422)
                    ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
                    event_info = {
                        "kind": action,
                        "details": {"resource_id": record.id, "resource_label": event_resource_label(record), "enrollment_status": "issued", **ep_extra},
                    }
                    action_result = {
                        "id": record.id,
                        "label": record.label,
                        "kind": record.kind,
                        "status": "ready",
                        "enrollment_status": "issued",
                        "request_id": payload.get("request_id"),
                        "subject": actual_subject,
                        "subject_warning": subject_warning,
                        "chain_length": len(certs),
                        "key_type": record.key_type,
                        "endpoint_id": record.endpoint_id,
                    }
                else:
                    record = RadiusMaterial.model_validate({
                        "label": payload["label"],
                        "kind": "client",
                        "certificate": None,
                        "private_key": payload["private_key"],
                        "csr": payload["csr"],
                        "csr_subject": payload.get("csr_subject"),
                        "key_type": payload.get("key_type"),
                        "endpoint_id": payload.get("endpoint_id"),
                        "enrollment_ca_id": payload.get("enrollment_ca_id"),
                        "enrollment_request_id": payload.get("enrollment_request_id"),
                        "enrollment_template": payload.get("enrollment_template"),
                        "enrollment_status": "pending_approval",
                    })
                    materials[record.id] = record
                    require(len(materials) <= LAB_MATERIAL_LIMIT, "At most 128 RADIUS materials", 422)
                    ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
                    event_info = {
                        "kind": action,
                        "details": {
                            "resource_id": record.id,
                            "resource_label": event_resource_label(record),
                            "enrollment_status": "pending_approval",
                            "request_id": record.enrollment_request_id,
                            **ep_extra,
                        },
                    }
                    action_result = {
                        "id": record.id,
                        "label": record.label,
                        "kind": record.kind,
                        "status": "pending_csr",
                        "enrollment_status": "pending_approval",
                        "enrollment_ca_id": record.enrollment_ca_id,
                        "enrollment_request_id": record.enrollment_request_id,
                        "enrollment_template": record.enrollment_template,
                        "csr": record.csr,
                        "subject": record.csr_subject,
                        "csr_subject": record.csr_subject,
                        "key_type": record.key_type,
                        "endpoint_id": record.endpoint_id,
                    }

        elif action == "radius-material-check-enrollment":
            previous = get_item(materials, payload["id"])
            require(previous.kind == "client" and bool(previous.private_key), "No stored private key for this record", 422)
            require(bool(previous.csr) and not previous.certificate, "Certificate is already installed for this record", 422)
            try:
                key_spki = private_key_spki(previous.private_key, previous.key_password)
            except Exception:
                require(False, "Stored private key could not be loaded", 422)
            try:
                normalized_pem, certs = parse_signed_certificate_bundle(
                    certificate=payload.get("certificate"),
                    expected_public_key_spki=key_spki,
                )
            except ValueError as exc:
                require(False, str(exc), 422)
            require(
                verify_certificate_matches_key(certs[0], previous.private_key, previous.key_password),
                "Certificate public key does not match the stored private key",
                422,
            )
            actual_subject = certs[0].subject.rfc4514_string()[:512]
            subject_warning = adcs_subject_override_warning(
                issued_cert=certs[0],
                csr_pem=previous.csr,
                requested_subject=previous.csr_subject,
                enrolling_as_override=bool(payload.get("enrolling_as_override")),
            )
            record = RadiusMaterial.model_validate({
                **previous.model_dump(),
                "certificate": normalized_pem,
                "csr": None,
                "csr_subject": actual_subject,
                "enrollment_ca_id": None,
                "enrollment_request_id": None,
                "enrollment_template": None,
                "enrollment_status": None,
            })
            materials[record.id] = record
            changed_endpoints = [
                eid for eid, ep in endpoints.items()
                if any(src.supplicant and record.id in (src.supplicant.trust_id, src.supplicant.client_identity_id, src.supplicant.machine_client_identity_id) for src in ep.sources)
            ]
            ep_extra = {"endpoint_id": record.endpoint_id} if record.endpoint_id and record.endpoint_id in endpoints else {}
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record), **ep_extra},
            }
            action_result = {
                "id": record.id,
                "label": record.label,
                "kind": record.kind,
                "status": "ready",
                "enrollment_status": "issued",
                "request_id": payload.get("request_id"),
                "subject": actual_subject,
                "subject_warning": subject_warning,
                "chain_length": len(certs),
                "endpoint_id": record.endpoint_id,
            }

        elif action == "ca-save":
            fields = dict(payload)
            clear_password = bool(fields.pop("clear_password", False))
            previous = cas.get(fields.get("id"))
            if previous is not None:
                if clear_password:
                    fields["password"] = None
                elif "password" not in fields or fields["password"] in (None, ""):
                    fields["password"] = previous.password
                if fields.get("ldap_transport") == "sasl" and "tls_verify" not in fields:
                    fields["tls_verify"] = "none"
                    fields["tls_trust_id"] = None
                if fields.get("kind") == "adcs_rpc" and previous.kind != "adcs_rpc" and "auth_mode" not in fields:
                    fields["auth_mode"] = "ntlm"
            else:
                if clear_password or fields.get("password") in (None, ""):
                    fields["password"] = None
            record = CertificateAuthority.model_validate({**(previous.model_dump() if previous else {}), **fields})
            cas[record.id] = record
            if len(cas) > LAB_CA_LIMIT:
                configuration_error(f"At most {LAB_CA_LIMIT} certificate authorities")
            _check_catalog_ca(materials, record)
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record)},
            }
            action_result = {
                "id": record.id,
                "ca": Engine._redact_ca(record.model_dump(mode="json")),
            }

        elif action == "ca-delete":
            cid = payload["id"]
            previous = get_item(cas, cid)
            del cas[cid]
            for mid, mat in list(materials.items()):
                if mat.enrollment_ca_id == cid:
                    materials[mid] = RadiusMaterial.model_validate({
                        **mat.model_dump(),
                        "enrollment_ca_id": None,
                    })
            event_info = {
                "kind": action,
                "details": {"resource_id": cid, "resource_label": event_resource_label(previous)},
            }
            action_result = {}

        elif action == "radius-material-save":
            fields = dict(payload)
            previous = materials.get(fields.get("id"))
            if previous:
                for name in ("certificate", "private_key", "key_password"):
                    if fields.get(name) == "":
                        fields.pop(name)
                if fields.get("certificate") and "csr" not in fields:
                    fields["csr"] = None
                    fields["enrollment_ca_id"] = None
                    fields["enrollment_request_id"] = None
                    fields["enrollment_template"] = None
                    fields["enrollment_status"] = None
            record = RadiusMaterial.model_validate({**(previous.model_dump() if previous else {}), **fields})
            materials[record.id] = record
            if len(materials) > LAB_MATERIAL_LIMIT:
                configuration_error("At most 128 RADIUS materials")
            if previous is not None and (previous.kind != record.kind or bool(previous.certificate) != bool(record.certificate)):
                _check_catalog_material_dependents(materials, templates, endpoints, record.id, cas, material_label=previous.label)
            changed_endpoints = [
                eid for eid, ep in endpoints.items()
                if any(src.supplicant and record.id in (src.supplicant.trust_id, src.supplicant.client_identity_id, src.supplicant.machine_client_identity_id) for src in ep.sources)
            ]
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record)},
            }
            action_result = {"id": record.id}

        elif action == "radius-material-delete":
            mid = payload["id"]
            previous = get_item(materials, mid)
            del materials[mid]
            _check_catalog_material_dependents(materials, templates, endpoints, mid, cas, material_label=previous.label)
            event_info = {
                "kind": action,
                "details": {"resource_id": mid, "resource_label": event_resource_label(previous)},
            }
            action_result = {}

        elif action == "radius-template-save":
            fields = dict(payload)
            previous = templates.get(fields.get("id"))
            if "profile" in fields:
                fields["profile"] = merge_supplicant(previous.profile if previous else None, fields["profile"])
            fields["revision"] = previous.revision + 1 if previous else 0
            record = SupplicantTemplate.model_validate({**(previous.model_dump() if previous else {}), **fields})
            templates[record.id] = record
            if len(templates) > LAB_TEMPLATE_LIMIT:
                configuration_error("At most 256 supplicant templates")
            _check_catalog_profile(materials, record.profile)
            event_info = {
                "kind": action,
                "details": {"resource_id": record.id, "resource_label": event_resource_label(record)},
            }
            action_result = {"id": record.id}

        elif action == "radius-template-delete":
            tid = payload["id"]
            previous = get_item(templates, tid)
            del templates[tid]
            event_info = {
                "kind": action,
                "details": {"resource_id": tid, "resource_label": event_resource_label(previous)},
            }
            action_result = {}

        else:
            raise CommandError(404, "Unknown catalog command")

        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        result = {
            **(action_result or {}),
            "revision": next_rev,
            "configuration_revision": next_cfg_rev,
            "simulation_ms": self.sim_ms,
        }
        idem = copy.deepcopy(self.idempotency) if key else self.idempotency
        if key:
            idem[key] = {"signature": signature, "result": result}
            idem = dict(list(idem.items())[-256:])

        with self.store.transaction():
            self.store.put(
                "lab_catalog",
                self._catalog_kv(
                    endpoints=endpoints,
                    materials=materials,
                    templates=templates,
                    certificate_authorities=cas,
                ),
            )
            self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
            if key:
                self.store.put("lab_idempotency", idem)

        self.endpoints = endpoints
        self.materials = materials
        self.templates = templates
        self.certificate_authorities = cas
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self.idempotency = idem
        if action in ("endpoint-edit", "endpoint-delete"):
            self._endpoint_arp_cache.clear()

        if self.switch_order:
            sync_payload = self._shared_library_payload(
                changed_endpoints=changed_endpoints,
                restart_supplicant=restart_supplicant,
                event=event_info,
            )
            for sid in list(self.switch_order):
                eng = self.engines[sid]
                eng.state.revision = next_rev - 1
                eng.state.configuration_revision = next_cfg_rev - 1
                await eng.execute("sync-shared-library", sync_payload)
                eng.state.revision = next_rev
                eng.state.configuration_revision = next_cfg_rev
                if restart_supplicant or changed_endpoints:
                    await self.adapters[sid]._reconcile()
                    await eng.dynamic.reconcile()

        return result

    async def execute_mutation(
        self,
        switch_id: str | None,
        action: str,
        payload: dict,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        """Execute a lab-catalog or switch-scoped mutation with topology-wide consistency."""
        if action in self.CATALOG_ACTIONS:
            return await self.execute_catalog(action, payload, expected, key, expected_config)

        if action == "detach":
            # Detach finds whichever switch currently holds the endpoint (works even if active switch changed).
            self.require_storage()
            eid = payload["id"]
            require(eid in self.endpoints, "Resource not found", 404)
            owner_sid = next((s for s in self.switch_order if eid in self.engines[s].state.cfg.attachments), None)
            sid = owner_sid if owner_sid is not None else self.resolve_switch_id(switch_id)
            eng = self.engines[sid]
            eng.state.revision = self.revision
            eng.state.configuration_revision = self.configuration_revision
            result = await eng.execute("detach", payload, expected, key, expected_config)
            self._sync_revisions_from(eng)
            self._endpoint_arp_cache.clear()
            await self.adapters[sid]._reconcile()
            await eng.dynamic.reconcile()
            return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

        sid = self.resolve_switch_id(switch_id)
        eng = self.engines[sid]
        eng.state.revision = self.revision
        eng.state.configuration_revision = self.configuration_revision

        is_replay = bool(key and key in eng.idempotency)

        if action == "attach" and len(self.switch_order) > 1:
            eid = payload["id"]
            pid = payload["port_id"]
            if not is_replay:
                self.check_lab_revision(expected, expected_config)
                require(eid in eng.state.cfg.endpoints, "Resource not found", 404)
                require(pid in eng.state.cfg.ports, "Resource not found", 404)
                require(pid not in eng.state.link_peers, "Disconnect the inter-switch link before attaching an endpoint")
                target_port = eng.state.cfg.ports[pid]
                require(target_port.mode == "shared" or not [e for e in eng.state.attached(pid) if e != eid],
                        "Direct port already has an endpoint")
                for other_sid in self.switch_order:
                    if other_sid == sid:
                        continue
                    other_eng = self.engines[other_sid]
                    if eid in other_eng.state.cfg.attachments:
                        await other_eng.execute("detach", {"id": eid})
                        await self.adapters[other_sid]._reconcile()
                        await other_eng.dynamic.reconcile()
                        # Keep expected revisions aligned for the target switch attach below.
                        eng.state.revision = self.revision
                        eng.state.configuration_revision = self.configuration_revision

        result = await eng.execute(action, payload, expected, key, expected_config)
        self._sync_revisions_from(eng)

        if not is_replay and action in (
            "attach", "port-edit", "port-bulk-edit", "port-delete",
            "vlan-edit", "vlan-delete", "switch-edit", "arp-clear",
        ):
            self._endpoint_arp_cache.clear()

        if not is_replay and action == "source-authentication" and len(self.switch_order) > 1:
            eid = payload["id"]
            for other_sid in self.switch_order:
                if other_sid == sid:
                    continue
                other_eng = self.engines[other_sid]
                if eid in other_eng.state.cfg.attachments:
                    await other_eng.execute(action, payload)
                    self._sync_revisions_from(other_eng)
                    await self.adapters[other_sid]._reconcile()
                    await other_eng.dynamic.reconcile()

        return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def copy_switch_settings(
        self,
        target_switch_id: str,
        source_switch_id: str,
        *,
        snmp: bool = False,
        radius: bool = False,
        vlans: bool = False,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        require(snmp or radius or vlans, "Choose SNMP access, RADIUS settings, VLANs, or a combination to copy", 422)
        require(target_switch_id != source_switch_id, "Source and destination switches must be different", 422)
        src_eng = self.get_engine(source_switch_id)
        dst_eng = self.get_engine(target_switch_id)
        dst_eng.state.revision = self.revision
        dst_eng.state.configuration_revision = self.configuration_revision
        src_cfg = src_eng.state.cfg
        dst_cfg = dst_eng.state.cfg
        payload: dict = {
            "source_switch_id": source_switch_id,
            "snmp": bool(snmp),
            "radius": bool(radius),
            "vlans": bool(vlans),
        }
        if snmp:
            payload["snmp_data"] = {
                "views": {k: v.model_dump(mode="json") for k, v in src_cfg.views.items()},
                "groups": {k: v.model_dump(mode="json") for k, v in src_cfg.groups.items()},
                "credentials": {k: v.model_dump(mode="json") for k, v in src_cfg.credentials.items()},
                "targets": {k: v.model_dump(mode="json") for k, v in src_cfg.targets.items()},
                "sys_object_id": src_cfg.switch.identity.sys_object_id,
            }
        if radius:
            payload["radius_data"] = copy_radius_settings(src_cfg, dst_cfg).model_dump(mode="json")
        if vlans:
            payload["vlans_data"] = {
                str(vid): v.model_dump(mode="json") for vid, v in copy_vlans(src_cfg, dst_cfg).items()
            }
        result = await dst_eng.execute("switch-copy-settings", payload, expected, key, expected_config)
        self._sync_revisions_from(dst_eng)
        self._endpoint_arp_cache.clear()
        if vlans:
            await self.reconcile_topology()
        await self.adapters[target_switch_id]._reconcile()
        await dst_eng.dynamic.reconcile()
        return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def create_switch(self, payload: dict) -> dict:
        self.require_storage()
        require(len(self.switch_order) < MAX_SWITCHES, f"Switch limit reached ({MAX_SWITCHES})", 429)
        sid = payload.get("id")
        if sid is not None:
            sid = str(sid).strip()
            require(bool(SWITCH_ID_RE.fullmatch(sid)),
                    "Switch ID must be 1–64 alphanumeric/dash/underscore characters", 422)
            require(sid not in self.engines, "Switch ID already exists", 409)
        else:
            sid = self._next_switch_id()

        port_count = payload.get("port_count", 8)
        require(type(port_count) is int and 0 <= port_count <= 256, "Port count must be 0–256", 422)
        cfg = initial_configuration(port_count)
        cfg.paused = self.paused
        cfg.endpoints = copy.deepcopy(self.endpoints)
        cfg.radius.materials = copy.deepcopy(self.materials)
        cfg.radius.templates = copy.deepcopy(self.templates)
        cfg.radius.certificate_authorities = copy.deepcopy(self.certificate_authorities)
        cfg.switch.name = payload.get("name") or self._next_switch_name()
        cfg.switch.base_mac = payload.get("base_mac") or self._next_base_mac(port_count)
        if "description" in payload and payload["description"] is not None:
            cfg.switch.description = payload["description"]
        if "contact" in payload and payload["contact"] is not None:
            cfg.switch.contact = payload["contact"]
        if "location" in payload and payload["location"] is not None:
            cfg.switch.location = payload["location"]
        if "management_ip" in payload:
            cfg.switch.management_ip = payload["management_ip"]
        if "lldp_enabled" in payload and payload["lldp_enabled"] is not None:
            cfg.switch.lldp_enabled = bool(payload["lldp_enabled"])

        copy_from = payload.get("copy_snmp_access_from")
        if copy_from is not None:
            src_cfg = self.get_engine(copy_from).state.cfg
            cfg.views = copy.deepcopy(src_cfg.views)
            cfg.groups = copy.deepcopy(src_cfg.groups)
            cfg.credentials = copy.deepcopy(src_cfg.credentials)
            cfg.targets = copy.deepcopy(src_cfg.targets)
            if not payload.get("sys_object_id") and src_cfg.switch.identity.sys_object_id:
                cfg.switch.identity.sys_object_id = src_cfg.switch.identity.sys_object_id
            if not payload.get("sys_descr"):
                cfg.switch.identity.sys_descr = src_cfg.switch.identity.sys_descr

        if payload.get("sys_descr") is not None:
            cfg.switch.identity.sys_descr = payload["sys_descr"]
        if "sys_object_id" in payload:
            cfg.switch.identity.sys_object_id = payload["sys_object_id"]

        snmp_in = payload.get("snmp") or {}
        explicit_host = snmp_in.get("host") or payload.get("snmp_host")
        snmp_host = explicit_host or _default_snmp_listen_host(cfg.switch.management_ip, cfg.snmp.host)
        snmp_port = snmp_in.get("port") if "port" in snmp_in else payload.get("snmp_port", cfg.snmp.port)
        snmp_enabled = snmp_in.get("enabled") if "enabled" in snmp_in else payload.get("snmp_enabled", False)
        cfg.snmp = SnmpSettings(
            enabled=bool(snmp_enabled),
            host=snmp_host,
            port=snmp_port,
            max_varbinds=snmp_in.get("max_varbinds", cfg.snmp.max_varbinds),
        )
        coa_host = _default_coa_listen_host(cfg.switch.management_ip, cfg.radius.dynamic_authorization.host)
        dynamic = cfg.radius.dynamic_authorization
        cfg.radius.dynamic_authorization = type(dynamic).model_validate({**dynamic.model_dump(), "host": coa_host})

        copy_radius_from = payload.get("copy_radius_settings_from")
        if copy_radius_from is not None:
            src_cfg = self.get_engine(copy_radius_from).state.cfg
            cfg.radius = copy_radius_settings(src_cfg, cfg)

        copy_vlans_from = payload.get("copy_vlans_from")
        if copy_vlans_from is not None:
            src_cfg = self.get_engine(copy_vlans_from).state.cfg
            cfg.vlans = copy_vlans(src_cfg, cfg)

        # Re-validate complete Configuration before persisting anything.
        cfg = Configuration.model_validate(cfg.model_dump(mode="json"))

        scoped = self.store.scoped(sid)
        eng = Engine(cfg, scoped, initial_sim_ms=self.sim_ms)
        adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock)
        self._attach_engine_hooks(eng, adapter)
        self.switch_order.append(sid)
        self.engines[sid] = eng
        self.adapters[sid] = adapter
        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        try:
            with self.store.transaction():
                self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
        except Exception:
            self.switch_order.remove(sid)
            self.engines.pop(sid, None)
            self.adapters.pop(sid, None)
            raise
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self._sync_revisions_to_engines()
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return {
            "id": sid,
            "name": cfg.switch.name,
            "revision": self.revision,
            "configuration_revision": self.configuration_revision,
        }

    async def delete_switch(self, switch_id: str) -> dict:
        self.require_storage()
        eng = self.get_engine(switch_id)
        adapter = self.adapters[switch_id]

        removed_links = [
            lid for lid, link in self.links.items()
            if link.a_switch_id == switch_id or link.b_switch_id == switch_id
        ]
        for lid in removed_links:
            del self.links[lid]

        await adapter._close_async()
        await eng.dynamic.close()
        await eng.close_radius()

        self.switch_order.remove(switch_id)
        del self.engines[switch_id]
        del self.adapters[switch_id]
        self._endpoint_arp_cache.clear()

        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        with self.store.transaction():
            self.store.delete_switch_data(switch_id)
            self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self._sync_revisions_to_engines()

        await self.reconcile_topology()
        return {
            "id": switch_id,
            "removed_links": removed_links,
            "revision": self.revision,
            "configuration_revision": self.configuration_revision,
        }

    async def reboot_switch(self, switch_id: str | None, expected=None, key=None, expected_config=None) -> dict:
        sid = self.resolve_switch_id(switch_id)
        eng = self.engines[sid]
        adapter = self.adapters[sid]
        eng.state.revision = self.revision
        eng.state.configuration_revision = self.configuration_revision
        require(eng.state.cfg.switch.powered_on, "Switch is powered off; power it on instead of rebooting", 409)
        has_links = any(l.a_switch_id == sid or l.b_switch_id == sid for l in self.links.values())

        previous = eng.state
        if has_links:
            self.check_lab_revision(expected, expected_config)
            if not (key and key in eng.idempotency):
                await self.reconcile_topology(down_switches=frozenset({sid}))

        result = await eng.execute("reboot", {}, expected, key, expected_config)
        self._sync_revisions_from(eng)
        if eng.state is not previous:
            if len(self.switch_order) == 1:
                self.sim_ms = 0
            self._endpoint_arp_cache.clear()
            await adapter._close_async()
            adapter.configured = {}
            adapter.cold_sent = False
            if has_links:
                await self.reconcile_topology(propagate_existing=False)
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def shutdown_switch(self, switch_id: str | None, expected=None, key=None, expected_config=None) -> dict:
        sid = self.resolve_switch_id(switch_id)
        eng = self.engines[sid]
        adapter = self.adapters[sid]
        eng.state.revision = self.revision
        eng.state.configuration_revision = self.configuration_revision
        previous = eng.state
        result = await eng.execute("shutdown", {}, expected, key, expected_config)
        self._sync_revisions_from(eng)
        if eng.state is not previous:
            self._endpoint_arp_cache.clear()
            await adapter._close_async()
            await eng.dynamic.close()
            await self.reconcile_topology()
        return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def power_on_switch(self, switch_id: str | None, expected=None, key=None, expected_config=None) -> dict:
        sid = self.resolve_switch_id(switch_id)
        eng = self.engines[sid]
        adapter = self.adapters[sid]
        eng.state.revision = self.revision
        eng.state.configuration_revision = self.configuration_revision
        previous = eng.state
        result = await eng.execute(
            "power-on",
            {"sim_ms": self.sim_ms, "paused": self.paused},
            expected,
            key,
            expected_config,
        )
        self._sync_revisions_from(eng)
        if eng.state is not previous:
            self._endpoint_arp_cache.clear()
            await adapter._close_async()
            adapter.configured = {}
            adapter.cold_sent = False
            await self.reconcile_topology(propagate_existing=False)
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return {**result, "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def create_link(self, payload: dict) -> dict:
        self.require_storage()
        require(len(self.links) < MAX_LINKS, f"Link limit reached ({MAX_LINKS})", 429)
        data = dict(payload)
        admit_common_vlans = bool(data.pop("admit_common_vlans", False))
        link = Link.model_validate(data)
        require(link.id not in self.links, "Link ID already exists", 409)
        eng_a = self.get_engine(link.a_switch_id)
        eng_b = self.get_engine(link.b_switch_id)
        require(link.a_port_id in eng_a.state.cfg.ports, "Port A not found", 404)
        require(link.b_port_id in eng_b.state.cfg.ports, "Port B not found", 404)
        require(link.a_port_id not in eng_a.state.cfg.attachments.values(),
                "Disconnect endpoint from Port A before creating a link", 409)
        require(link.b_port_id not in eng_b.state.cfg.attachments.values(),
                "Disconnect endpoint from Port B before creating a link", 409)
        for existing in self.links.values():
            endpoints = {(existing.a_switch_id, existing.a_port_id), (existing.b_switch_id, existing.b_port_id)}
            require((link.a_switch_id, link.a_port_id) not in endpoints, "Port A is already connected to a link", 409)
            require((link.b_switch_id, link.b_port_id) not in endpoints, "Port B is already connected to a link", 409)

        if admit_common_vlans:
            common = sorted((set(eng_a.state.cfg.vlans) & set(eng_b.state.cfg.vlans)) - {1})
            if common:
                for target_eng, target_pid in ((eng_a, link.a_port_id), (eng_b, link.b_port_id)):
                    port = target_eng.state.cfg.ports[target_pid]
                    admitted = sorted(set(port.admitted) | set(common))
                    forbidden = [v for v in port.forbidden if v not in common]
                    if admitted != port.admitted or forbidden != port.forbidden:
                        target_eng.state.revision = self.revision
                        target_eng.state.configuration_revision = self.configuration_revision
                        await target_eng.execute("port-edit", {"id": target_pid, "patch": {"admitted": admitted, "forbidden": forbidden}})
                        self._sync_revisions_from(target_eng)

        self.links[link.id] = link
        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        try:
            with self.store.transaction():
                self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
        except Exception:
            self.links.pop(link.id, None)
            raise
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self._sync_revisions_to_engines()
        await self.reconcile_topology()
        return {**self.link_snapshot(link.id), "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def edit_link(self, link_id: str, patch: dict) -> dict:
        self.require_storage()
        existing = self.links.get(link_id)
        require(existing is not None, "Link not found", 404)
        require(not set(patch) - {"admin_up", "speed_mbps", "stp_blocked", "label"}, "Unsupported link field", 422)
        updated = Link.model_validate({**existing.model_dump(), **patch})
        self.links[link_id] = updated
        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        try:
            with self.store.transaction():
                self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
        except Exception:
            self.links[link_id] = existing
            raise
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self._sync_revisions_to_engines()
        await self.reconcile_topology()
        return {**self.link_snapshot(link_id), "revision": self.revision, "configuration_revision": self.configuration_revision}

    async def delete_link(self, link_id: str) -> dict:
        self.require_storage()
        existing = self.links.get(link_id)
        require(existing is not None, "Link not found", 404)
        del self.links[link_id]
        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        try:
            with self.store.transaction():
                self.store.put("topology", self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev))
        except Exception:
            self.links[link_id] = existing
            raise
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev
        self._sync_revisions_to_engines()
        await self.reconcile_topology()
        return {"id": link_id, "revision": self.revision, "configuration_revision": self.configuration_revision}

    def _switch_active_vlans(self, sid: str) -> set[int]:
        eng = self.engines.get(sid)
        if eng is None or not eng.state.cfg.switch.powered_on:
            return set()
        s = eng.state
        cfg = s.cfg
        vids: set[int] = set()
        for eid, pid in cfg.attachments.items():
            ep = cfg.endpoints.get(eid)
            port = cfg.ports.get(pid)
            if ep is None or not ep.active or port is None or not s.up(pid):
                continue
            for src in ep.sources:
                vid = port.pvid if src.tag == "untagged" else src.tag
                if port.authentication.control == "auto":
                    sess = s.session(pid, src.mac)
                    if sess is None:
                        continue
                    vid = s.session_vid(sess)
                elif port.authentication.control == "force-unauthorized":
                    continue
                if vid in cfg.vlans and vid in port.admitted and vid not in port.forbidden:
                    vids.add(vid)
        for row in s.fdb.values():
            if row["expires_at_ms"] > s.sim_ms and row["vid"] in cfg.vlans:
                vids.add(row["vid"])
        return vids

    def _link_vlan_warning(self, link: Link, op_up: dict, stp_state: dict) -> dict | None:
        if not op_up.get(link.id):
            return None
        eng_a = self.engines.get(link.a_switch_id)
        eng_b = self.engines.get(link.b_switch_id)
        if eng_a is None or eng_b is None:
            return None
        cfg_a, cfg_b = eng_a.state.cfg, eng_b.state.cfg
        pa = cfg_a.ports.get(link.a_port_id)
        pb = cfg_b.ports.get(link.b_port_id)
        if pa is None or pb is None:
            return None
        a_admitted = {v for v in pa.admitted if v in cfg_a.vlans and v not in pa.forbidden}
        b_admitted = {v for v in pb.admitted if v in cfg_b.vlans and v not in pb.forbidden}
        common = a_admitted & b_admitted
        only_a = sorted(a_admitted - b_admitted)
        only_b = sorted(b_admitted - a_admitted)
        native_mismatch = None
        if pa.pvid in pa.untagged and pb.pvid in pb.untagged and pa.pvid != pb.pvid:
            native_mismatch = [pa.pvid, pb.pvid]

        active_a = self._switch_active_vlans(link.a_switch_id)
        active_b = self._switch_active_vlans(link.b_switch_id)
        untrunked_active = sorted((active_a | active_b) - common)

        if not only_a and not only_b and native_mismatch is None and not untrunked_active:
            return None

        details: list[str] = []
        if untrunked_active:
            vlist = ", ".join(str(v) for v in untrunked_active)
            details.append(
                f"Active VLAN{'s' if len(untrunked_active) > 1 else ''} {vlist} not admitted on both ends "
                f"({cfg_a.switch.name} {pa.name}: {sorted(a_admitted) or ['none']}; "
                f"{cfg_b.switch.name} {pb.name}: {sorted(b_admitted) or ['none']})."
            )
        if only_a:
            details.append(
                f"{cfg_a.switch.name} {pa.name} admits VLAN{'s' if len(only_a) > 1 else ''} "
                f"{', '.join(str(v) for v in only_a)} not admitted on {cfg_b.switch.name} {pb.name}."
            )
        if only_b:
            details.append(
                f"{cfg_b.switch.name} {pb.name} admits VLAN{'s' if len(only_b) > 1 else ''} "
                f"{', '.join(str(v) for v in only_b)} not admitted on {cfg_a.switch.name} {pa.name}."
            )
        if native_mismatch is not None:
            details.append(
                f"Native (untagged) PVID mismatch: {cfg_a.switch.name} {pa.name} uses VLAN {native_mismatch[0]} "
                f"while {cfg_b.switch.name} {pb.name} uses VLAN {native_mismatch[1]}."
            )

        mismatched = sorted(set(only_a) | set(only_b))
        if untrunked_active:
            vshort = ", ".join(str(v) for v in untrunked_active[:3])
            if len(untrunked_active) > 3:
                vshort += ", ..."
            summary = f"VLAN {vshort} not trunked"
        elif mismatched:
            vshort = ", ".join(str(v) for v in mismatched[:3])
            if len(mismatched) > 3:
                vshort += ", ..."
            summary = f"VLAN mismatch ({vshort})"
        else:
            summary = f"Native VLAN mismatch ({native_mismatch[0]} / {native_mismatch[1]})"

        return {
            "summary": summary,
            "details": details,
            "mismatched_vlans": mismatched,
            "untrunked_active_vlans": untrunked_active,
            "only_a_vlans": only_a,
            "only_b_vlans": only_b,
            "native_mismatch": native_mismatch,
        }

    def link_snapshot(self, link_id: str) -> dict:
        op_up, stp_state, _ = compute_stp(self.engines, self.links, down_switches=self._powered_off_switches())
        return self._format_link(self.links[link_id], op_up, stp_state)

    def _format_link(self, link: Link, op_up: dict, stp_state: dict) -> dict:
        eng_a = self.engines.get(link.a_switch_id)
        eng_b = self.engines.get(link.b_switch_id)
        pa = eng_a.state.cfg.ports.get(link.a_port_id) if eng_a else None
        pb = eng_b.state.cfg.ports.get(link.b_port_id) if eng_b else None
        a_sees_b = bool(eng_a and eng_a.state.link_peers.get(link.a_port_id, {}).get("lldp_neighbor"))
        b_sees_a = bool(eng_b and eng_b.state.link_peers.get(link.b_port_id, {}).get("lldp_neighbor"))
        return {
            **link.model_dump(mode="json"),
            "a_switch_name": eng_a.state.cfg.switch.name if eng_a else link.a_switch_id,
            "a_port_name": pa.name if pa else link.a_port_id,
            "b_switch_name": eng_b.state.cfg.switch.name if eng_b else link.b_switch_id,
            "b_port_name": pb.name if pb else link.b_port_id,
            "operational_up": bool(op_up.get(link.id, False)),
            "stp_state": stp_state.get(link.id, "down"),
            "auto_stp_blocked": bool(op_up.get(link.id) and not link.stp_blocked and stp_state.get(link.id) == "blocking"),
            "lldp_a_sees_b": a_sees_b,
            "lldp_b_sees_a": b_sees_a,
            "vlan_warning": self._link_vlan_warning(link, op_up, stp_state),
        }

    def endpoints_snapshot(self, item_id: str | None = None) -> dict | None:
        if item_id is not None:
            ep = self.endpoints.get(item_id)
            if ep is None:
                return None
            return {"revision": self.revision, "data": Engine._redact_endpoint(ep.model_dump(mode="json"))}
        return {
            "revision": self.revision,
            "data": {eid: Engine._redact_endpoint(ep.model_dump(mode="json")) for eid, ep in self.endpoints.items()},
        }

    def materials_snapshot(self) -> dict:
        return {
            "revision": self.revision,
            "data": {mid: Engine._redact_material(m.model_dump(mode="json")) for mid, m in self.materials.items()},
        }

    def templates_snapshot(self) -> dict:
        return {
            "revision": self.revision,
            "data": {tid: Engine._redact_template(t.model_dump(mode="json")) for tid, t in self.templates.items()},
        }

    def certificate_authorities_snapshot(self) -> dict:
        return {
            "revision": self.revision,
            "data": {cid: Engine._redact_ca(ca.model_dump(mode="json")) for cid, ca in self.certificate_authorities.items()},
        }

    def topology_snapshot(self, *, background_error: str | None = None) -> dict:
        op_up, stp_state, roots = compute_stp(self.engines, self.links, down_switches=self._powered_off_switches())
        switches = []
        endpoint_attachments = {}
        endpoint_communications = {}
        for sid in self.switch_order:
            eng = self.engines[sid]
            s = eng.state
            cfg = s.cfg
            status = self.adapters[sid].status()
            up_ports = sum(1 for pid in cfg.ports if s.up(pid))
            for eid, pid in cfg.attachments.items():
                if pid in cfg.ports:
                    endpoint_attachments[eid] = {
                        "switch_id": sid,
                        "switch_name": cfg.switch.name,
                        "port_id": pid,
                        "port_name": cfg.ports[pid].name,
                    }
            for (ceid, csid), cstat in s.comm_status.items():
                endpoint_communications[f"{ceid}:{csid}"] = dict(cstat)
            r = cfg.radius
            has_radius = bool(
                r.servers
                or r.accounting.enabled
                or r.accounting.targets
                or r.dynamic_authorization.enabled
                or r.dynamic_authorization.senders
            )
            switches.append({
                "id": sid,
                "name": cfg.switch.name,
                "description": cfg.switch.description,
                "powered_on": cfg.switch.powered_on,
                "base_mac": cfg.switch.base_mac,
                "management_ip": cfg.switch.management_ip,
                "effective_management_ip": effective_management_ip(cfg),
                "l3_interfaces": switch_l3_interfaces(cfg),
                "lldp_enabled": cfg.switch.lldp_enabled,
                "sys_object_id": cfg.switch.identity.sys_object_id,
                "snmp": cfg.snmp.model_dump(mode="json"),
                "snmp_status": status,
                "has_snmp_access": bool(cfg.credentials or cfg.switch.identity.sys_object_id),
                "has_radius_settings": has_radius,
                "has_custom_vlans": any(vid != 1 for vid in cfg.vlans),
                "port_count": len(cfg.ports),
                "ports_up": up_ports,
                "vlan_count": len(cfg.vlans),
                "endpoint_count": len(self.endpoints),
                "fdb_count": len(s.fdb),
                "arp_count": len(eng.arp_snapshot()),
                "lldp_neighbor_count": len(eng.lldp_snapshot()),
                "stp_root_switch_id": roots.get(sid, sid) if cfg.switch.powered_on else None,
                "is_stp_root": cfg.switch.powered_on and roots.get(sid, sid) == sid,
                "revision": self.revision,
                "configuration_revision": self.configuration_revision,
                "unsaved": s.configuration_dirty,
                "uptime": s.uptime(),
            })
        fault = self.storage_fault
        warning = (
            f"Storage is faulted ({fault}). Showing the last confirmed snapshot; "
            "writes and trap sends require a successful restart from the saved database."
            if fault
            else self.startup_warning or background_error
        )
        return {
            "switches": switches,
            "links": [self._format_link(link, op_up, stp_state) for link in self.links.values()],
            "endpoints": {eid: Engine._redact_endpoint(ep.model_dump(mode="json")) for eid, ep in self.endpoints.items()},
            "endpoint_attachments": endpoint_attachments,
            "endpoint_communications": endpoint_communications,
            "radius": {
                "materials": {mid: Engine._redact_material(m.model_dump(mode="json")) for mid, m in self.materials.items()},
                "templates": {tid: Engine._redact_template(t.model_dump(mode="json")) for tid, t in self.templates.items()},
                "certificate_authorities": {cid: Engine._redact_ca(ca.model_dump(mode="json")) for cid, ca in self.certificate_authorities.items()},
            },
            "paused": self.paused,
            "simulation_ms": self.sim_ms,
            "advance": self.active_advance_status(),
            "revision": self.revision,
            "configuration_revision": self.configuration_revision,
            "fixed_ports": {"snmp": fixed_port("snmp"), "coa": fixed_port("coa")},
            "storage_status": self.storage_status(),
            "warning": warning,
        }

    def _is_waiting_advance(self, switch_id: str) -> bool:
        st = self.engines[switch_id].state
        return bool(st.radius_attempts or (st.advance_operation and st.advance_operation["status"] == "waiting"))

    def _sync_idempotency_advance(self, op: dict | None) -> None:
        if not op or not self.idempotency:
            return
        public_op = {k: v for k, v in op.items() if k != "epoch"}
        changed = False
        for entry in self.idempotency.values():
            prior_op = entry.get("result", {}).get("advance")
            if prior_op and prior_op.get("id") == public_op["id"]:
                entry["result"].update(advance=public_op.copy(), simulation_ms=public_op["reached_ms"])
                changed = True
        if changed and not self.storage_fault:
            with self.store.transaction():
                self.store.put("lab_idempotency", self.idempotency)

    async def execute_clock(
        self,
        action: str,
        payload: dict | None = None,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        """Synchronize lab-level pause/resume/advance/cancel across 0..N switches and run L2/L3 forwarding + ARP."""
        payload = payload or {}

        if action in ("pause", "resume"):
            self.require_storage()
            signature = hashlib.sha256(json.dumps([action, payload], sort_keys=True).encode()).hexdigest() if key else None
            if key and key in self.idempotency:
                prior = self.idempotency[key]
                require(prior["signature"] == signature, "Idempotency key was used for another command")
                return prior["result"]
            self.check_lab_revision(expected, expected_config)
            if action == "resume":
                waiting = self.active_advance_status()
                require(not waiting or waiting["status"] != "waiting",
                        "An advance owns the timeline; complete or cancel it before resuming")
            new_paused = action == "pause"
            next_rev = self.revision + 1
            next_cfg_rev = self.configuration_revision + 1
            result = {
                "revision": next_rev,
                "configuration_revision": next_cfg_rev,
                "simulation_ms": self.sim_ms,
            }
            idem = copy.deepcopy(self.idempotency) if key else self.idempotency
            if key:
                idem[key] = {"signature": signature, "result": result}
                idem = dict(list(idem.items())[-256:])
            with self.store.transaction():
                self.store.put(
                    "topology",
                    self._topology_kv(revision=next_rev, configuration_revision=next_cfg_rev, paused=new_paused),
                )
                if key:
                    self.store.put("lab_idempotency", idem)
            self.paused = new_paused
            self.revision = next_rev
            self.configuration_revision = next_cfg_rev
            self.idempotency = idem
            for sid in list(self.switch_order):
                eng = self.engines[sid]
                eng.state.revision = next_rev - 1
                eng.state.configuration_revision = next_cfg_rev - 1
                await eng.execute(action, {})
                eng.state.revision = next_rev
                eng.state.configuration_revision = next_cfg_rev
            return result

        if action == "advance":
            is_auto = bool(payload.get("automatic"))
            duration = payload.get("duration_ms")
            require(type(duration) is int and 0 < duration <= 86400000, "Duration must be 1–86400000 ms", 422)

            if is_auto:
                if self.storage_fault or self.paused:
                    return {
                        "revision": self.revision,
                        "configuration_revision": self.configuration_revision,
                        "simulation_ms": self.sim_ms,
                        "advance": self.active_advance_status(),
                    }
                if not self.switch_order:
                    self.sim_ms += duration
                    return {
                        "revision": self.revision,
                        "configuration_revision": self.configuration_revision,
                        "simulation_ms": self.sim_ms,
                    }
                emitted = []
                any_advanced = False
                any_rev_bumped = False
                for sid in list(self.switch_order):
                    if self._is_waiting_advance(sid):
                        continue
                    eng = self.engines[sid]
                    before_rev = eng.state.revision
                    local_emitted = []
                    await eng.execute("advance", {"duration_ms": duration, "automatic": True}, _emitted=local_emitted)
                    any_advanced = True
                    if eng.state.revision != before_rev:
                        any_rev_bumped = True
                    for item in local_emitted:
                        emitted.append((item[0], sid, *item[1:]))
                if emitted:
                    await self._process_emitted(emitted)
                    any_rev_bumped = True
                if any_advanced:
                    self.sim_ms += duration
                if any_rev_bumped:
                    self.revision = max(self.revision + 1, max((e.state.revision for e in self.engines.values()), default=0))
                    self._sync_revisions_to_engines()
                return {
                    "revision": self.revision,
                    "configuration_revision": self.configuration_revision,
                    "simulation_ms": self.sim_ms,
                    "advance": self.active_advance_status(),
                }

            # Manual clock advance
            self.require_storage()
            signature = hashlib.sha256(json.dumps([action, payload], sort_keys=True).encode()).hexdigest() if key else None
            if key and key in self.idempotency:
                prior = self.idempotency[key]
                require(prior["signature"] == signature, "Idempotency key was used for another command")
                return prior["result"]
            self.check_lab_revision(expected, expected_config)
            waiting = self.active_advance_status()
            require(
                not waiting or waiting["status"] != "waiting",
                "An advance already owns the timeline: " + (waiting["id"] if waiting else ""),
            )
            require(self.paused, "Pause the clock before manual advancement")

            if not self.switch_order:
                self.sim_ms += duration
                next_rev = self.revision + 1
                result = {
                    "revision": next_rev,
                    "configuration_revision": self.configuration_revision,
                    "simulation_ms": self.sim_ms,
                }
                idem = copy.deepcopy(self.idempotency) if key else self.idempotency
                if key:
                    idem[key] = {"signature": signature, "result": result}
                    idem = dict(list(idem.items())[-256:])
                with self.store.transaction():
                    self.store.put("topology", self._topology_kv(revision=next_rev))
                    if key:
                        self.store.put("lab_idempotency", idem)
                self.revision = next_rev
                self.idempotency = idem
                return result

            emitted = []
            waiting_op = None
            for sid in list(self.switch_order):
                eng = self.engines[sid]
                local_emitted = []
                res = await eng.execute("advance", {"duration_ms": duration}, _emitted=local_emitted)
                for item in local_emitted:
                    emitted.append((item[0], sid, *item[1:]))
                if res.get("advance") and res["advance"].get("status") == "waiting" and waiting_op is None:
                    waiting_op = res["advance"]
            if emitted:
                await self._process_emitted(emitted)
            if waiting_op is not None:
                self.sim_ms = waiting_op["reached_ms"]
            else:
                self.sim_ms += duration
            next_rev = max(self.revision + 1, max((e.state.revision for e in self.engines.values()), default=0))
            result = {
                "revision": next_rev,
                "configuration_revision": self.configuration_revision,
                "simulation_ms": self.sim_ms,
                **({"advance": waiting_op} if waiting_op is not None else {}),
            }
            idem = copy.deepcopy(self.idempotency) if key else self.idempotency
            if key:
                idem[key] = {"signature": signature, "result": result}
                idem = dict(list(idem.items())[-256:])
            with self.store.transaction():
                self.store.put("topology", self._topology_kv(revision=next_rev))
                if key:
                    self.store.put("lab_idempotency", idem)
            self.revision = next_rev
            self.idempotency = idem
            self._sync_revisions_to_engines()
            return result

        if action == "advance-cancel":
            self.require_storage()
            self.check_lab_revision(expected, expected_config)
            op_id = payload.get("id")
            owner_eng = next(
                (self.engines[sid] for sid in self.switch_order
                 if self.engines[sid].state.advance_operation
                 and self.engines[sid].state.advance_operation.get("id") == op_id),
                None,
            )
            require(owner_eng is not None, "This advance is no longer current")
            owner_eng.state.revision = self.revision
            owner_eng.state.configuration_revision = self.configuration_revision
            res = await owner_eng.execute("advance-cancel", {"id": op_id}, expected, key, expected_config)
            self._sync_revisions_from(owner_eng)
            self._sync_idempotency_advance(owner_eng.state.advance_operation)
            with self.store.transaction():
                self.store.put("topology", self._topology_kv())
            return {
                **res,
                "revision": self.revision,
                "configuration_revision": self.configuration_revision,
                "simulation_ms": self.sim_ms,
            }

        raise CommandError(404, "Unknown clock command")

    def _vlan_bfs(self, fwd_adj, origin_sid: str, origin_pid: str | None, origin_vid: int):
        """Loop-free BFS across forwarding links for a VLAN broadcast domain."""
        vid_at: dict[str, int] = {origin_sid: origin_vid}
        in_port_at: dict[str, str | None] = {origin_sid: origin_pid}
        parent: dict[str, tuple[str, str, str, int, int]] = {}
        flood_hops: list[tuple[str, str, str, str, int, int]] = []
        discard_hops: list[tuple[str, str, str, str]] = []
        queue = deque([(origin_sid, origin_pid, origin_vid)])
        while queue:
            cur_sid, in_pid, cur_vid = queue.popleft()
            cur_cfg = self.engines[cur_sid].state.cfg
            if not cur_cfg.switch.powered_on:
                continue
            for out_pid, nxt_sid, nxt_in_pid in fwd_adj.get(cur_sid, ()):
                if out_pid == in_pid or nxt_sid in vid_at:
                    continue
                out_port = cur_cfg.ports.get(out_pid)
                if out_port is None:
                    continue
                if cur_vid not in cur_cfg.vlans or cur_vid not in out_port.admitted or cur_vid in out_port.forbidden:
                    continue
                is_untagged = cur_vid in out_port.untagged
                nxt_eng = self.engines[nxt_sid]
                nxt_cfg = nxt_eng.state.cfg
                if not nxt_cfg.switch.powered_on:
                    continue
                nxt_port = nxt_cfg.ports.get(nxt_in_pid)
                if nxt_port is None:
                    continue
                nxt_vid = nxt_port.pvid if is_untagged else cur_vid
                if (nxt_port.authentication.control == "force-unauthorized"
                        or nxt_vid not in nxt_cfg.vlans
                        or nxt_vid not in nxt_port.admitted
                        or nxt_vid in nxt_port.forbidden):
                    discard_hops.append((cur_sid, out_pid, nxt_sid, nxt_in_pid))
                    continue
                vid_at[nxt_sid] = nxt_vid
                in_port_at[nxt_sid] = nxt_in_pid
                parent[nxt_sid] = (cur_sid, out_pid, nxt_in_pid, cur_vid, nxt_vid)
                flood_hops.append((cur_sid, out_pid, nxt_sid, nxt_in_pid, cur_vid, nxt_vid))
                queue.append((nxt_sid, nxt_in_pid, nxt_vid))
        return vid_at, in_port_at, parent, flood_hops, discard_hops

    def _path_hops(self, parent: dict, origin_sid: str, dest_sid: str) -> list[tuple[str, str, str, str, int, int]]:
        hops = []
        cur = dest_sid
        while cur != origin_sid:
            prev_sid, out_pid, in_pid, prev_vid, cur_vid = parent[cur]
            hops.append((prev_sid, out_pid, cur, in_pid, prev_vid, cur_vid))
            cur = prev_sid
        hops.reverse()
        return hops

    def _reverse_hops_admitted(self, hops: list[tuple[str, str, str, str, int, int]]) -> list[tuple[str, str, str, str, int, int]] | None:
        rev: list[tuple[str, str, str, str, int, int]] = []
        for s_from, out_pid, s_to, in_pid, v_from, v_to in reversed(hops):
            cfg_to = self.engines[s_to].state.cfg
            cfg_from = self.engines[s_from].state.cfg
            p_out = cfg_to.ports.get(in_pid)
            p_in = cfg_from.ports.get(out_pid)
            if p_out is None or p_in is None:
                return None
            if v_to not in cfg_to.vlans or v_to not in p_out.admitted or v_to in p_out.forbidden:
                return None
            is_untagged = v_to in p_out.untagged
            arr_vid = p_in.pvid if is_untagged else v_to
            if (p_in.authentication.control == "force-unauthorized"
                    or arr_vid not in cfg_from.vlans
                    or arr_vid not in p_in.admitted
                    or arr_vid in p_in.forbidden):
                return None
            rev.append((s_to, in_pid, s_from, out_pid, v_to, arr_vid))
        return rev

    def _find_same_vlan_target(self, vid_at: dict[str, int], target_ip: str, exclude_source: tuple[str, str] | None):
        """Find a reachable switch L3 interface or active endpoint owning target_ip on the VLAN domain."""
        for sw_id in self.switch_order:
            if sw_id not in vid_at:
                continue
            sw_vid = vid_at[sw_id]
            cfg = self.engines[sw_id].state.cfg
            if not cfg.switch.powered_on:
                continue
            for iface in switch_l3_interfaces(cfg):
                if iface["vid"] == sw_vid and iface["ip_address"] == target_ip:
                    return {
                        "kind": "switch",
                        "switch_id": sw_id,
                        "vid": sw_vid,
                        "mac": cfg.switch.base_mac,
                        "port_id": None,
                        "label": iface["label"],
                    }
        for sw_id in self.switch_order:
            if sw_id not in vid_at:
                continue
            sw_vid = vid_at[sw_id]
            eng = self.engines[sw_id]
            st = eng.state
            cfg = st.cfg
            if not cfg.switch.powered_on:
                continue
            for eid, pid in cfg.attachments.items():
                ep = cfg.endpoints.get(eid)
                port = cfg.ports.get(pid)
                if ep is None or not ep.active or port is None or not st.up(pid):
                    continue
                for src in ep.sources:
                    if exclude_source is not None and (eid, src.id) == exclude_source:
                        continue
                    if src.ip_address != target_ip:
                        continue
                    if port.authentication.control == "force-unauthorized":
                        continue
                    if port.authentication.control == "auto":
                        sess = st.session(pid, src.mac)
                        if sess is None:
                            continue
                        src_vid = st.session_vid(sess)
                        allowed = src.tag == "untagged" or src.tag == src_vid
                    else:
                        src_vid = port.pvid if src.tag == "untagged" else src.tag
                        allowed = src_vid in port.admitted
                    if allowed and src_vid == sw_vid and src_vid in cfg.vlans and src_vid not in port.forbidden:
                        return {
                            "kind": "endpoint",
                            "switch_id": sw_id,
                            "vid": sw_vid,
                            "mac": src.mac,
                            "port_id": pid,
                            "endpoint_id": eid,
                            "source_id": src.id,
                            "label": ep.name,
                        }
        return None

    def _diagnose_unreachable(self, fwd_adj, origin_sid: str, origin_vid: int, target_ip: str, exclude_source) -> tuple[str, str]:
        """Explain clearly why target_ip could not be reached via ARP."""
        phys_reached = {origin_sid}
        q = deque([origin_sid])
        while q:
            cur = q.popleft()
            for _, nxt, _ in fwd_adj.get(cur, ()):
                if nxt not in phys_reached:
                    phys_reached.add(nxt)
                    q.append(nxt)

        for sw_id in self.switch_order:
            cfg = self.engines[sw_id].state.cfg
            for iface in switch_l3_interfaces(cfg):
                if iface["ip_address"] == target_ip:
                    if not cfg.switch.powered_on:
                        return ("switch-powered-off", f"Target {target_ip} belongs to {cfg.switch.name}, which is powered off.")
                    if iface["vid"] != origin_vid:
                        return (
                            "vlan-mismatch-no-gateway",
                            f"Target {target_ip} ({cfg.switch.name} {iface['label']}) is on VLAN {iface['vid']}; "
                            f"no L3 SVI gateway bridges VLAN {origin_vid} and VLAN {iface['vid']}.",
                        )
                    if sw_id in phys_reached:
                        return (
                            "vlan-blocked-on-link",
                            f"Target {target_ip} ({cfg.switch.name}) is on VLAN {origin_vid}, "
                            f"but VLAN {origin_vid} is not admitted across the inter-switch link path.",
                        )
                    return (
                        "link-down-or-disconnected",
                        f"Target {target_ip} ({cfg.switch.name}) is unreachable (no forwarding link path).",
                    )

        for sw_id in self.switch_order:
            eng = self.engines[sw_id]
            st = eng.state
            cfg = st.cfg
            for eid, pid in cfg.attachments.items():
                ep = cfg.endpoints.get(eid)
                port = cfg.ports.get(pid)
                if ep is None or port is None:
                    continue
                for src in ep.sources:
                    if exclude_source is not None and (eid, src.id) == exclude_source:
                        continue
                    if src.ip_address != target_ip:
                        continue
                    if not cfg.switch.powered_on:
                        return ("switch-powered-off", f"Target endpoint {ep.name} ({target_ip}) is on {cfg.switch.name}, which is powered off.")
                    if not ep.active or not st.up(pid):
                        return ("target-inactive", f"Target endpoint {ep.name} ({target_ip}) is inactive or on a down port.")
                    dst_vid = port.pvid if src.tag == "untagged" else src.tag
                    if dst_vid != origin_vid:
                        return (
                            "vlan-mismatch-no-gateway",
                            f"Target endpoint {ep.name} ({target_ip}) is on VLAN {dst_vid}; "
                            f"no L3 SVI gateway bridges VLAN {origin_vid} and VLAN {dst_vid}.",
                        )
                    if sw_id in phys_reached:
                        return (
                            "vlan-blocked-on-link",
                            f"Target endpoint {ep.name} ({target_ip}) is on {cfg.switch.name} VLAN {origin_vid}, "
                            f"but VLAN {origin_vid} is not admitted across the inter-switch link path.",
                        )
                    return (
                        "link-down-or-disconnected",
                        f"Target endpoint {ep.name} ({target_ip}) on {cfg.switch.name} has no forwarding link path.",
                    )

        for eid, ep in self.endpoints.items():
            for src in ep.sources:
                if exclude_source is not None and (eid, src.id) == exclude_source:
                    continue
                if src.ip_address == target_ip:
                    return ("target-inactive", f"Target endpoint {ep.name} ({target_ip}) is not attached to any switch port.")

        return ("unknown-ip", f"No reachable host or switch owns {target_ip} on VLAN {origin_vid} (ARP unanswered).")

    async def _propagate_emitted(self, emitted, *, count_traffic: bool = True):
        """Alias for _process_emitted accepting 6-tuples or 10-tuples."""
        normalized = []
        for item in emitted:
            if len(item) == 6:
                normalized.append((*item, None, None, None, None))
            else:
                normalized.append(item)
        return await self._process_emitted(normalized, count_traffic=count_traffic)

    async def _process_emitted(self, emitted, *, count_traffic: bool = True):
        """Realistic L2 broadcast/unicast forwarding, ARP resolution, and L3 SVI gateway routing."""
        _, stp_state, _ = compute_stp(self.engines, self.links, down_switches=self._powered_off_switches())
        fwd_adj: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for lid, link in self.links.items():
            if stp_state.get(lid) != "forwarding":
                continue
            fwd_adj[link.a_switch_id].append((link.a_port_id, link.b_switch_id, link.b_port_id))
            fwd_adj[link.b_switch_id].append((link.b_port_id, link.a_switch_id, link.a_port_id))

        has_targets = any(len(item) >= 10 and item[9] for item in emitted)
        if not fwd_adj and not has_targets:
            return

        arrivals: dict[str, list[tuple[int, str, str, int, int]]] = defaultdict(list)
        discards: dict[str, list[tuple[str, int]]] = defaultdict(list)
        egress: dict[str, list[tuple[str, int]]] = defaultdict(list)
        arp_updates: dict[str, list[tuple[int, str, str, str, int]]] = defaultdict(list)
        comm_statuses: dict[str, list[tuple[str, str, dict | None]]] = defaultdict(list)
        batch_arp: set[tuple[str, int, str]] = set()

        def has_switch_arp(sw_id: str, vid: int, ip_addr: str) -> bool:
            if (sw_id, vid, ip_addr) in batch_arp:
                return True
            st = self.engines[sw_id].state
            if (vid, ip_addr) in st.arp:
                return True
            return any(e.vid == vid and e.ip_address == ip_addr for e in st.cfg.static_arp.values())

        def record_arp(sw_id: str, sw_ms: int, pid: str, ip_addr: str, mac_addr: str, vid: int):
            arp_updates[sw_id].append((sw_ms, pid, ip_addr, mac_addr, vid))
            batch_arp.add((sw_id, vid, ip_addr))

        def peer_ms(sw_id: str, offset_from_end: int) -> int:
            return max(0, self.engines[sw_id].state.sim_ms - offset_from_end)

        def emit_hops(hops, mac_addr: str, frame_octets: int, offset_from_end: int):
            for s_from, out_pid, s_to, in_pid, _, arr_vid in hops:
                if count_traffic:
                    egress[s_from].append((out_pid, frame_octets))
                arrivals[s_to].append((peer_ms(s_to, offset_from_end), in_pid, mac_addr, arr_vid, frame_octets))

        def emit_flood(flood_hops, discard_hops, mac_addr: str, frame_octets: int, offset_from_end: int):
            for s_from, out_pid, s_to, in_pid, _, arr_vid in flood_hops:
                if count_traffic:
                    egress[s_from].append((out_pid, frame_octets))
                arrivals[s_to].append((peer_ms(s_to, offset_from_end), in_pid, mac_addr, arr_vid, frame_octets))
            if count_traffic:
                for s_from, out_pid, s_to, in_pid in discard_hops:
                    egress[s_from].append((out_pid, frame_octets))
                    discards[s_to].append((in_pid, frame_octets))

        emitted.sort(key=lambda item: self.engines[item[1]].state.sim_ms - item[0], reverse=True)
        for item in emitted:
            frame_ms, origin_sid, origin_pid, src_mac, origin_vid, octets, eid, sid, src_ip, target_ip = item
            if not self.engines[origin_sid].state.cfg.switch.powered_on:
                continue
            offset_from_end = max(0, self.engines[origin_sid].state.sim_ms - frame_ms)
            vid_at, in_port_at, parent, flood_hops, discard_hops = self._vlan_bfs(fwd_adj, origin_sid, origin_pid, origin_vid)

            if not target_ip:
                emit_flood(flood_hops, discard_hops, src_mac, octets, offset_from_end)
                continue

            if not src_ip:
                if eid and sid:
                    comm_statuses[origin_sid].append((eid, sid, {
                        "state": "unresolved",
                        "target_ip": target_ip,
                        "reason": "missing-source-ip",
                        "detail": "Configure a source IPv4 address on this traffic source to communicate with a target IP.",
                        "last_attempt_ms": frame_ms,
                    }))
                continue

            if target_ip == src_ip:
                if eid and sid:
                    comm_statuses[origin_sid].append((eid, sid, {
                        "state": "unresolved",
                        "target_ip": target_ip,
                        "reason": "self-target",
                        "detail": f"Target IP {target_ip} matches this source's own IP address.",
                        "last_attempt_ms": frame_ms,
                    }))
                continue

            exclude_src = (eid, sid) if (eid and sid) else None
            cache_key = (origin_sid, origin_pid, origin_vid, src_ip, target_ip)
            arp_octets = 64

            target = self._find_same_vlan_target(vid_at, target_ip, exclude_src)
            if target is not None:
                dest_sid = target["switch_id"]
                dest_vid = target["vid"]
                fwd_hops = self._path_hops(parent, origin_sid, dest_sid)
                rev_hops = self._reverse_hops_admitted(fwd_hops)
                if rev_hops is not None:
                    cached = self._endpoint_arp_cache.get(cache_key)
                    arp_valid = (
                        cached is not None
                        and cached["learned_ms"] <= frame_ms < cached["expires_at_ms"]
                        and cached["dest_sid"] == dest_sid
                        and cached["target_mac"] == target["mac"]
                        and (target["kind"] != "switch" or has_switch_arp(dest_sid, dest_vid, src_ip))
                    )
                    if not arp_valid:
                        emit_flood(flood_hops, discard_hops, src_mac, arp_octets, offset_from_end)
                        if count_traffic and target["kind"] == "endpoint" and target["port_id"]:
                            egress[dest_sid].append((target["port_id"], arp_octets))
                        if target["kind"] == "endpoint" and target["port_id"]:
                            arrivals[dest_sid].append((peer_ms(dest_sid, offset_from_end), target["port_id"], target["mac"], dest_vid, arp_octets))
                        emit_hops(rev_hops, target["mac"], arp_octets, offset_from_end)
                        if count_traffic:
                            egress[origin_sid].append((origin_pid, arp_octets))
                        arp_ttl = self.engines[dest_sid if target["kind"] == "switch" else origin_sid].state.cfg.switch.arp_aging_seconds * 1000
                        self._endpoint_arp_cache[cache_key] = {
                            "dest_sid": dest_sid,
                            "target_mac": target["mac"],
                            "learned_ms": frame_ms,
                            "expires_at_ms": frame_ms + arp_ttl,
                        }

                    emit_hops(fwd_hops, src_mac, octets, offset_from_end)
                    if target["kind"] == "endpoint" and target["port_id"]:
                        if count_traffic:
                            egress[dest_sid].append((target["port_id"], octets))
                        arrivals[dest_sid].append((peer_ms(dest_sid, offset_from_end), target["port_id"], target["mac"], dest_vid, octets))
                        emit_hops(rev_hops, target["mac"], octets, offset_from_end)
                        if count_traffic:
                            egress[origin_sid].append((origin_pid, octets))
                    else:
                        dest_in_pid = in_port_at[dest_sid]
                        if dest_in_pid is not None:
                            record_arp(dest_sid, peer_ms(dest_sid, offset_from_end), dest_in_pid, src_ip, src_mac, dest_vid)
                        emit_hops(rev_hops, target["mac"], octets, offset_from_end)
                        if count_traffic:
                            egress[origin_sid].append((origin_pid, octets))

                    if eid and sid:
                        dst_name = self.engines[dest_sid].state.cfg.switch.name
                        detail = (
                            f"Resolved to {dst_name} ({target['label']}) on VLAN {dest_vid}"
                            if target["kind"] == "switch"
                            else f"Resolved to {target['label']} ({target_ip}) on {dst_name} VLAN {dest_vid}"
                        )
                        comm_statuses[origin_sid].append((eid, sid, {
                            "state": "resolved",
                            "target_ip": target_ip,
                            "target_kind": target["kind"],
                            "target_switch_id": dest_sid,
                            "target_switch_name": dst_name,
                            "target_mac": target["mac"],
                            "routed": False,
                            "hops": len(fwd_hops),
                            "detail": detail,
                            "last_attempt_ms": frame_ms,
                        }))
                    continue

            routed_done = False
            for gw_sid in self.switch_order:
                if gw_sid not in vid_at:
                    continue
                gw_cfg = self.engines[gw_sid].state.cfg
                if not gw_cfg.switch.powered_on:
                    continue
                gw_src_vid = vid_at[gw_sid]
                gw_ifaces = switch_l3_interfaces(gw_cfg)
                src_iface = next((i for i in gw_ifaces if i["vid"] == gw_src_vid), None)
                if src_iface is None:
                    continue
                other_ifaces = [i for i in gw_ifaces if i["vid"] != gw_src_vid]
                if not other_ifaces:
                    continue

                leg1_fwd = self._path_hops(parent, origin_sid, gw_sid)
                leg1_rev = self._reverse_hops_admitted(leg1_fwd)
                if leg1_rev is None:
                    continue
                gw_in_pid = in_port_at[gw_sid]
                if gw_in_pid is None:
                    continue

                own_target_iface = next((i for i in other_ifaces if i["ip_address"] == target_ip), None)
                if own_target_iface is not None:
                    gw_mac = gw_cfg.switch.base_mac
                    cached = self._endpoint_arp_cache.get(cache_key)
                    arp_valid = (
                        cached is not None
                        and cached["learned_ms"] <= frame_ms < cached["expires_at_ms"]
                        and cached["dest_sid"] == gw_sid
                        and has_switch_arp(gw_sid, gw_src_vid, src_ip)
                    )
                    if not arp_valid:
                        emit_flood(flood_hops, discard_hops, src_mac, arp_octets, offset_from_end)
                        emit_hops(leg1_rev, gw_mac, arp_octets, offset_from_end)
                        if count_traffic:
                            egress[origin_sid].append((origin_pid, arp_octets))
                        self._endpoint_arp_cache[cache_key] = {
                            "dest_sid": gw_sid,
                            "target_mac": gw_mac,
                            "learned_ms": frame_ms,
                            "expires_at_ms": frame_ms + gw_cfg.switch.arp_aging_seconds * 1000,
                        }
                    emit_hops(leg1_fwd, src_mac, octets, offset_from_end)
                    record_arp(gw_sid, peer_ms(gw_sid, offset_from_end), gw_in_pid, src_ip, src_mac, gw_src_vid)
                    emit_hops(leg1_rev, gw_mac, octets, offset_from_end)
                    if count_traffic:
                        egress[origin_sid].append((origin_pid, octets))
                    if eid and sid:
                        comm_statuses[origin_sid].append((eid, sid, {
                            "state": "resolved",
                            "target_ip": target_ip,
                            "target_kind": "switch",
                            "target_switch_id": gw_sid,
                            "target_switch_name": gw_cfg.switch.name,
                            "target_mac": gw_mac,
                            "routed": True,
                            "gateway_switch_id": gw_sid,
                            "gateway_switch_name": gw_cfg.switch.name,
                            "hops": len(leg1_fwd),
                            "detail": f"Routed via {gw_cfg.switch.name} (VLAN {gw_src_vid} -> VLAN {own_target_iface['vid']} {own_target_iface['label']})",
                            "last_attempt_ms": frame_ms,
                        }))
                    routed_done = True
                    break

                for dst_iface in other_ifaces:
                    gw_dst_vid = dst_iface["vid"]
                    d_vid_at, d_in_port_at, d_parent, d_flood_hops, d_discard_hops = self._vlan_bfs(fwd_adj, gw_sid, None, gw_dst_vid)
                    r_target = self._find_same_vlan_target(d_vid_at, target_ip, exclude_src)
                    if r_target is None:
                        continue
                    dst_sid = r_target["switch_id"]
                    dst_vid = r_target["vid"]
                    leg2_fwd = self._path_hops(d_parent, gw_sid, dst_sid)
                    leg2_rev = self._reverse_hops_admitted(leg2_fwd)
                    if leg2_rev is None:
                        continue
                    gw_mac = gw_cfg.switch.base_mac
                    gw_dst_pid = leg2_fwd[0][1] if leg2_fwd else r_target["port_id"]
                    cached = self._endpoint_arp_cache.get(cache_key)
                    arp_valid = (
                        cached is not None
                        and cached["learned_ms"] <= frame_ms < cached["expires_at_ms"]
                        and cached["dest_sid"] == dst_sid
                        and cached.get("gw_sid") == gw_sid
                        and has_switch_arp(gw_sid, gw_src_vid, src_ip)
                        and has_switch_arp(gw_sid, gw_dst_vid, target_ip)
                    )
                    if not arp_valid:
                        emit_flood(flood_hops, discard_hops, src_mac, arp_octets, offset_from_end)
                        emit_hops(leg1_rev, gw_mac, arp_octets, offset_from_end)
                        if count_traffic:
                            egress[origin_sid].append((origin_pid, arp_octets))
                        emit_flood(d_flood_hops, d_discard_hops, gw_mac, arp_octets, offset_from_end)
                        if count_traffic and r_target["kind"] == "endpoint" and r_target["port_id"]:
                            egress[dst_sid].append((r_target["port_id"], arp_octets))
                        if r_target["kind"] == "endpoint" and r_target["port_id"]:
                            arrivals[dst_sid].append((peer_ms(dst_sid, offset_from_end), r_target["port_id"], r_target["mac"], dst_vid, arp_octets))
                        emit_hops(leg2_rev, r_target["mac"], arp_octets, offset_from_end)
                        self._endpoint_arp_cache[cache_key] = {
                            "dest_sid": dst_sid,
                            "gw_sid": gw_sid,
                            "target_mac": r_target["mac"],
                            "learned_ms": frame_ms,
                            "expires_at_ms": frame_ms + gw_cfg.switch.arp_aging_seconds * 1000,
                        }
                    emit_hops(leg1_fwd, src_mac, octets, offset_from_end)
                    record_arp(gw_sid, peer_ms(gw_sid, offset_from_end), gw_in_pid, src_ip, src_mac, gw_src_vid)
                    emit_hops(leg2_fwd, gw_mac, octets, offset_from_end)
                    if r_target["kind"] == "endpoint" and r_target["port_id"]:
                        if count_traffic:
                            egress[dst_sid].append((r_target["port_id"], octets))
                        arrivals[dst_sid].append((peer_ms(dst_sid, offset_from_end), r_target["port_id"], r_target["mac"], dst_vid, octets))
                    else:
                        dst_in_pid = d_in_port_at.get(dst_sid)
                        if dst_in_pid is not None:
                            record_arp(dst_sid, peer_ms(dst_sid, offset_from_end), dst_in_pid, dst_iface["ip_address"], gw_mac, dst_vid)
                    emit_hops(leg2_rev, r_target["mac"], octets, offset_from_end)
                    if gw_dst_pid is not None:
                        record_arp(gw_sid, peer_ms(gw_sid, offset_from_end), gw_dst_pid, target_ip, r_target["mac"], gw_dst_vid)
                    emit_hops(leg1_rev, gw_mac, octets, offset_from_end)
                    if count_traffic:
                        egress[origin_sid].append((origin_pid, octets))
                    if eid and sid:
                        dst_name = self.engines[dst_sid].state.cfg.switch.name
                        comm_statuses[origin_sid].append((eid, sid, {
                            "state": "resolved",
                            "target_ip": target_ip,
                            "target_kind": r_target["kind"],
                            "target_switch_id": dst_sid,
                            "target_switch_name": dst_name,
                            "target_mac": r_target["mac"],
                            "routed": True,
                            "gateway_switch_id": gw_sid,
                            "gateway_switch_name": gw_cfg.switch.name,
                            "hops": len(leg1_fwd) + len(leg2_fwd),
                            "detail": f"Routed via {gw_cfg.switch.name} (VLAN {gw_src_vid} -> VLAN {dst_vid}) to {r_target['label']} ({target_ip})",
                            "last_attempt_ms": frame_ms,
                        }))
                    routed_done = True
                    break
                if routed_done:
                    break

            if routed_done:
                continue

            self._endpoint_arp_cache.pop(cache_key, None)
            emit_flood(flood_hops, discard_hops, src_mac, arp_octets, offset_from_end)
            if eid and sid:
                reason, detail = self._diagnose_unreachable(fwd_adj, origin_sid, origin_vid, target_ip, exclude_src)
                comm_statuses[origin_sid].append((eid, sid, {
                    "state": "unresolved",
                    "target_ip": target_ip,
                    "reason": reason,
                    "detail": detail,
                    "last_attempt_ms": frame_ms,
                }))

        affected_sids = set(arrivals) | set(discards) | set(egress) | set(arp_updates) | set(comm_statuses)
        for sid in affected_sids:
            await self.engines[sid].execute(
                "propagate-frames",
                {
                    "arrivals": arrivals.get(sid, []),
                    "discards": discards.get(sid, []),
                    "egress": egress.get(sid, []),
                    "arp_updates": arp_updates.get(sid, []),
                    "comm_statuses": comm_statuses.get(sid, []),
                    "count_traffic": count_traffic,
                },
            )

    def export_scenario(self) -> dict:
        """Export the complete lab topology (0..N peer switches, shared endpoints, links, clock pause)
        without deployment identity, credentials, port authentication, or supplicant secrets."""
        endpoints_out = {}
        for eid, ep in self.endpoints.items():
            ep_dump = ep.model_dump(mode="json")
            for src in ep_dump["sources"]:
                src.pop("supplicant", None)
            endpoints_out[eid] = ep_dump

        switches_out = {}
        for sid in self.switch_order:
            c = self.engines[sid].state.cfg.model_dump(mode="json")
            for port in c["ports"].values():
                port.pop("authentication")
            switches_out[sid] = {
                "name": c["switch"]["name"],
                "description": c["switch"]["description"],
                "contact": c["switch"]["contact"],
                "location": c["switch"]["location"],
                "base_mac": c["switch"]["base_mac"],
                "management_ip": c["switch"]["management_ip"],
                "lldp_enabled": c["switch"]["lldp_enabled"],
                "lab_settings": {k: c["switch"][k] for k in ("legacy_vlan", "aging_seconds", "arp_aging_seconds")},
                "ports": c["ports"],
                "vlans": c["vlans"],
                "attachments": c["attachments"],
            }
        return {
            "schema_version": 2,
            "paused": bool(self.paused),
            "endpoints": endpoints_out,
            "switches": switches_out,
            "links": {lid: link.model_dump(mode="json") for lid, link in self.links.items()},
        }

    async def import_scenario(self, scenario: dict, *, expected=None, key=None, expected_config=None) -> dict:
        """Validate and apply a lab scenario (0..N peer switches, shared endpoints, links, clock pause)."""
        self.require_storage()
        signature = hashlib.sha256(json.dumps(["import", scenario], sort_keys=True).encode()).hexdigest() if key else None
        if key and key in self.idempotency:
            prior = self.idempotency[key]
            require(prior["signature"] == signature, "Idempotency key was used for another command")
            return prior["result"]
        self.check_lab_revision(expected, expected_config)

        require(
            isinstance(scenario, dict)
            and set(scenario) == {"schema_version", "paused", "endpoints", "switches", "links"}
            and scenario["schema_version"] == 2,
            "Invalid lab scenario; deployment settings cannot be imported",
            422,
        )
        raw_endpoints = scenario["endpoints"]
        raw_switches = scenario["switches"]
        raw_links = scenario["links"]
        require(isinstance(raw_endpoints, dict), "Invalid scenario endpoints", 422)
        require(isinstance(raw_switches, dict) and len(raw_switches) <= MAX_SWITCHES,
                f"Scenario may contain at most {MAX_SWITCHES} switches", 422)
        require(isinstance(raw_links, dict) and len(raw_links) <= MAX_LINKS, "Invalid scenario links", 422)
        paused = bool(scenario["paused"])

        shared_materials = {k: v.model_dump(mode="json") for k, v in self.materials.items()}
        shared_templates = {k: v.model_dump(mode="json") for k, v in self.templates.items()}
        shared_cas = {k: v.model_dump(mode="json") for k, v in self.certificate_authorities.items()}
        saved_supplicants = {
            (eid, src.id): src.supplicant.model_dump(mode="json")
            for eid, ep in self.endpoints.items()
            for src in ep.sources
            if src.supplicant is not None
        }

        validated_endpoints: dict[str, Endpoint] = {}
        unified_endpoints_raw: dict[str, dict] = {}
        for eid, efields in raw_endpoints.items():
            require(isinstance(efields, dict) and isinstance(efields.get("sources", []), list),
                    "Invalid endpoint shape", 422)
            ep_copy = copy.deepcopy(efields)
            for sfields in ep_copy.get("sources", []):
                require(isinstance(sfields, dict) and "supplicant" not in sfields,
                        "Scenario cannot contain supplicant security settings", 422)
                prof = saved_supplicants.get((eid, sfields.get("id")))
                if prof is not None:
                    sfields["supplicant"] = copy.deepcopy(prof)
            ep_obj = Endpoint.model_validate(ep_copy)
            require(ep_obj.id == eid, "Endpoint keys must match IDs", 422)
            for src in ep_obj.sources:
                _check_catalog_profile(self.materials, src.supplicant)
            validated_endpoints[eid] = ep_obj
            unified_endpoints_raw[eid] = ep_obj.model_dump(mode="json")

        require(len(validated_endpoints) <= LAB_ENDPOINT_LIMIT, "Endpoint capacity reached", 429)
        require(sum(len(e.sources) for e in validated_endpoints.values()) <= LAB_SOURCE_LIMIT,
                "Source capacity reached", 429)

        candidates: dict[str, Configuration] = {}
        allowed_sw_keys = {
            "name", "description", "contact", "location", "base_mac", "management_ip",
            "lldp_enabled", "lab_settings", "ports", "vlans", "attachments",
        }
        claimed_attachments: set[str] = set()
        ordered_sids = list(raw_switches.keys())
        for sid in ordered_sids:
            entry = raw_switches[sid]
            require(isinstance(sid, str) and bool(SWITCH_ID_RE.fullmatch(sid)),
                    f"Invalid switch ID in scenario: {sid!r}", 422)
            require(
                isinstance(entry, dict)
                and set(entry) <= allowed_sw_keys
                and {"ports", "vlans", "attachments", "lab_settings"} <= set(entry),
                f"Invalid switch entry for {sid}",
                422,
            )
            require(
                isinstance(entry["lab_settings"], dict)
                and {"legacy_vlan", "aging_seconds"} <= set(entry["lab_settings"]) <= {"legacy_vlan", "aging_seconds", "arp_aging_seconds"},
                f"Invalid lab settings for {sid}",
                422,
            )
            require(isinstance(entry["ports"], dict) and isinstance(entry["attachments"], dict),
                    f"Invalid ports or attachments for {sid}", 422)
            for eid in entry["attachments"]:
                require(eid in validated_endpoints, f"Switch {sid} attaches unknown endpoint {eid}", 422)
                require(eid not in claimed_attachments, "An endpoint cannot be attached to multiple switches", 422)
                claimed_attachments.add(eid)

            imported = copy.deepcopy(entry)
            existing_eng = self.engines.get(sid)
            if existing_eng is not None:
                base_cfg = existing_eng.state.cfg.model_dump(mode="json")
                saved_auth = {pid: p.authentication.model_dump() for pid, p in existing_eng.state.cfg.ports.items()}
            else:
                base_cfg = initial_configuration(0).model_dump(mode="json")
                base_cfg["snmp"]["host"] = _default_snmp_listen_host(
                    imported.get("management_ip"), base_cfg["snmp"]["host"]
                )
                base_cfg["radius"]["dynamic_authorization"]["host"] = _default_coa_listen_host(
                    imported.get("management_ip"), base_cfg["radius"]["dynamic_authorization"]["host"]
                )
                saved_auth = {}

            base_cfg["radius"]["materials"] = copy.deepcopy(shared_materials)
            base_cfg["radius"]["templates"] = copy.deepcopy(shared_templates)
            base_cfg["radius"]["certificate_authorities"] = copy.deepcopy(shared_cas)

            for pid, pfields in imported["ports"].items():
                require(isinstance(pfields, dict) and "authentication" not in pfields,
                        "Scenario cannot contain port authentication settings", 422)
                if pid in saved_auth:
                    pfields["authentication"] = saved_auth[pid]

            parsed_ports = [Port.model_validate(p) for p in imported["ports"].values()]
            sw_dict = {**base_cfg["switch"]}
            for field in ("name", "description", "contact", "location", "base_mac", "management_ip", "lldp_enabled"):
                if field in imported:
                    sw_dict[field] = imported[field]
            sw_dict.update(imported["lab_settings"])
            sw_dict["port_count"] = len(parsed_ports)
            sw_dict["next_bridge_port"] = max(sw_dict.get("next_bridge_port", 1), max((p.bridge_port for p in parsed_ports), default=0) + 1)
            sw_dict["next_if_index"] = max(sw_dict.get("next_if_index", 101), max((p.if_index for p in parsed_ports), default=100) + 1)

            merged = {
                **base_cfg,
                "switch": sw_dict,
                "ports": imported["ports"],
                "vlans": imported["vlans"],
                "endpoints": copy.deepcopy(unified_endpoints_raw),
                "attachments": imported["attachments"],
                "paused": paused,
            }
            cfg = Configuration.model_validate(merged)
            Engine.check_endpoint_capacity(cfg)
            Engine.check_source_capacity(cfg)
            candidates[sid] = cfg

        parsed_links: dict[str, Link] = {}
        booked_ports: set[tuple[str, str]] = set()
        for lid, raw in raw_links.items():
            link = Link.model_validate(raw)
            require(link.id == lid, "Link key must match ID", 422)
            require(link.a_switch_id in candidates and link.b_switch_id in candidates,
                    "Link references unknown switch", 422)
            cfg_a, cfg_b = candidates[link.a_switch_id], candidates[link.b_switch_id]
            require(link.a_port_id in cfg_a.ports and link.b_port_id in cfg_b.ports,
                    "Link references unknown port", 422)
            require(link.a_port_id not in cfg_a.attachments.values() and link.b_port_id not in cfg_b.attachments.values(),
                    "Linked port cannot also have an attached endpoint", 422)
            for ep_pair in ((link.a_switch_id, link.a_port_id), (link.b_switch_id, link.b_port_id)):
                require(ep_pair not in booked_ports, "Port cannot belong to multiple links", 422)
                booked_ports.add(ep_pair)
            parsed_links[lid] = link

        # Apply validated scenario: remove vanished switches, update/create switches, install catalog & links.
        removed = [sid for sid in list(self.switch_order) if sid not in candidates]
        for sid in removed:
            await self.adapters[sid]._close_async()
            await self.engines[sid].dynamic.close()
            await self.engines[sid].close_radius()
            self.switch_order.remove(sid)
            del self.engines[sid]
            del self.adapters[sid]
            with self.store.transaction():
                self.store.delete_switch_data(sid)

        next_rev = self.revision + 1
        next_cfg_rev = self.configuration_revision + 1
        self.sim_ms = 0
        self.paused = paused
        self.endpoints = validated_endpoints

        new_order = []
        for sid in ordered_sids:
            cfg = candidates[sid]
            new_order.append(sid)
            if sid in self.engines:
                eng = self.engines[sid]
                async with eng.lock:
                    s = copy.deepcopy(eng.state)
                    s.cfg = cfg.model_copy(deep=True)
                    s.reset_operational(sim_ms=0)
                    s.revision = next_rev - 1
                    s.event("scenario-import")
                    s.revision = next_rev
                    s.configuration_revision = next_cfg_rev
                    lab, logical = split_configuration(s.cfg)
                    s.configuration_dirty = logical != reconciled_startup(s.startup, lab["ports"])
                    if eng.store:
                        eng.store.commit(s, eng.idempotency, durable=True, save_startup=False)
                    eng.state = s
            else:
                scoped = self.store.scoped(sid)
                eng = Engine(cfg, scoped)
                eng.state.sim_ms = 0
                eng.state.revision = next_rev
                eng.state.configuration_revision = next_cfg_rev
                adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock)
                self._attach_engine_hooks(eng, adapter)
                self.engines[sid] = eng
                self.adapters[sid] = adapter

        self.switch_order = new_order
        self.links = parsed_links
        self._last_stp = {}
        self._last_transit = {}
        self._endpoint_arp_cache.clear()
        self.revision = next_rev
        self.configuration_revision = next_cfg_rev

        result = {
            "revision": self.revision,
            "configuration_revision": self.configuration_revision,
            "simulation_ms": self.sim_ms,
            "switches": len(self.switch_order),
            "links": len(self.links),
        }
        idem = copy.deepcopy(self.idempotency) if key else self.idempotency
        if key:
            idem[key] = {"signature": signature, "result": result}
            idem = dict(list(idem.items())[-256:])

        with self.store.transaction():
            self.store.put("topology", self._topology_kv())
            self.store.put("lab_catalog", self._catalog_kv())
            if key:
                self.store.put("lab_idempotency", idem)
        self.idempotency = idem

        await self.reconcile_topology()
        await self.reconcile_all_adapters()
        return result

    async def background_tick(self, elapsed_ms: int, now: float, last_bind_retry: float) -> float:
        """Service all switches and the shared lab clock on the 10Hz background loop with zero idle commits."""
        retry_due = now - last_bind_retry >= 1.0
        did_retry = False
        continued_emitted = []
        for sid in list(self.switch_order):
            eng = self.engines[sid]
            adapter = self.adapters[sid]
            await eng.dynamic.reconcile()
            await eng.dynamic.prune()
            await eng.authentication.service()
            await eng.accounting.service()
            if eng.storage_fault:
                continue
            if adapter.error == "listener_bind_failed" and eng.state.gate() and retry_due:
                did_retry = True
                await adapter.reconcile()
            local_emitted = []
            cont = await eng.continue_advance(_emitted=local_emitted)
            if cont is not None:
                self._sync_revisions_from(eng)
                self._sync_idempotency_advance(eng.state.advance_operation)
                self.sim_ms = max(self.sim_ms, eng.state.sim_ms)
            for item in local_emitted:
                continued_emitted.append((item[0], sid, *item[1:]))

        if continued_emitted:
            await self._process_emitted(continued_emitted)

        if not self.storage_fault and not self.paused:
            await self.execute_clock("advance", {"duration_ms": max(1, min(elapsed_ms, 60000)), "automatic": True})

        for sid in list(self.switch_order):
            if not self.engines[sid].storage_fault:
                await self.adapters[sid].drain_one()

        return now if did_retry else last_bind_retry

    async def close_all(self, step):
        """Close every switch's listeners and RADIUS workers cleanly during application shutdown."""
        for sid in list(self.switch_order):
            eng = self.engines[sid]
            adapter = self.adapters[sid]
            await step(eng.dynamic.close)
            await step(eng.close_radius)
            await step(adapter.close)
