"""Multi-switch topology coordinator: virtual switches, coupled links, STP, LLDP, and multi-hop FDB."""
from __future__ import annotations

import asyncio
import copy
import heapq
import os
import re
from collections import defaultdict, deque

from .common import CommandError, require
from .engine import Engine
from .models import (
    Configuration,
    Link,
    Port,
    SnmpSettings,
    Switch,
    copy_radius_settings,
    effective_management_ip,
    initial_configuration,
    port_mac,
    random_switch_base_mac,
)
from .snmp import SnmpAdapter
from .storage import Store

MAX_SWITCHES = 64
MAX_LINKS = 256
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


class Topology:
    """Owns N virtual switches (Engine + SnmpAdapter) and inter-switch links in one process."""

    PRIMARY = "default"
    SHARED_LIBRARY_ACTIONS = frozenset({
        "endpoint-create", "endpoint-edit", "endpoint-delete", "endpoint-clone",
        "source-supplicant-save",
        "radius-material-save", "radius-material-csr", "radius-material-complete-csr", "radius-material-delete",
        "radius-template-save", "radius-template-delete",
    })

    def __init__(self, primary_engine: Engine, primary_adapter: SnmpAdapter, store: Store):
        self.store = store
        self.switch_order: list[str] = [self.PRIMARY]
        self.engines: dict[str, Engine] = {self.PRIMARY: primary_engine}
        self.adapters: dict[str, SnmpAdapter] = {self.PRIMARY: primary_adapter}
        self.links: dict[str, Link] = {}
        self._last_stp: dict[str, str] = {}
        self._last_transit: dict[tuple[str, str], set[int]] = {}
        primary_adapter._on_set_commit = self._on_snmp_set_commit
        self._load_persisted()

    @property
    def io_lock(self) -> asyncio.Lock:
        # Always delegate to the primary adapter's io_lock so all switches share
        # one deadlock-free serialization boundary (and test monkeypatches work).
        return self.adapters[self.PRIMARY].io_lock

    def _on_snmp_set_commit(self):
        return self.reconcile_topology()

    def _load_persisted(self):
        saved = self.store.get("topology")
        if not saved:
            return
        if not isinstance(saved, dict) or saved.get("schema_version") != 1:
            raise ValueError("Invalid stored topology metadata")
        switches = saved.get("switches", [self.PRIMARY])
        if not isinstance(switches, list) or not switches or switches[0] != self.PRIMARY:
            raise ValueError("Invalid stored switch list")
        for sid in switches[1:]:
            if not isinstance(sid, str) or not SWITCH_ID_RE.fullmatch(sid) or sid in self.engines:
                raise ValueError(f"Invalid stored switch ID: {sid!r}")
            scoped = self.store.scoped(sid)
            cfg = scoped.load()
            if cfg is None:
                continue
            eng = Engine(cfg, scoped)
            adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock, on_set_commit=self._on_snmp_set_commit)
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
        self._reconcile_shared_library_on_boot()

    def _reconcile_shared_library_on_boot(self):
        """Merge legacy per-switch endpoints/materials/templates into one shared topology library."""
        if len(self.switch_order) < 2:
            return
        merged_endpoints = {}
        merged_materials = {}
        merged_templates = {}
        claimed_attachments = set()
        deduped_attachments = {}
        for sid in self.switch_order:
            cfg = self.engines[sid].state.cfg
            for mid, mat in cfg.radius.materials.items():
                merged_materials.setdefault(mid, copy.deepcopy(mat))
            for tid, tpl in cfg.radius.templates.items():
                merged_templates.setdefault(tid, copy.deepcopy(tpl))
            for eid, ep in cfg.endpoints.items():
                merged_endpoints.setdefault(eid, copy.deepcopy(ep))
            local_att = {}
            for eid, pid in cfg.attachments.items():
                if eid not in claimed_attachments and pid in cfg.ports:
                    claimed_attachments.add(eid)
                    local_att[eid] = pid
            deduped_attachments[sid] = local_att

        for sid in self.switch_order:
            eng = self.engines[sid]
            cfg = eng.state.cfg
            changed = (
                cfg.endpoints != merged_endpoints
                or cfg.radius.materials != merged_materials
                or cfg.radius.templates != merged_templates
                or cfg.attachments != deduped_attachments[sid]
            )
            if not changed:
                continue
            cfg.radius.materials = copy.deepcopy(merged_materials)
            cfg.radius.templates = copy.deepcopy(merged_templates)
            cfg.endpoints = copy.deepcopy(merged_endpoints)
            cfg.attachments = dict(deduped_attachments[sid])
            eng.state.egens = {eid: eng.state.egens.get(eid, copy.copy(eng.state.epoch)) for eid in cfg.endpoints}
            for eid in cfg.endpoints:
                eng.state.schedule(eid)
            if eng.store:
                eng.store.commit(eng.state, eng.idempotency, durable=True, save_startup=False)

    def _persist_topology(self):
        payload = {
            "schema_version": 1,
            "switches": list(self.switch_order),
            "links": {lid: link.model_dump(mode="json") for lid, link in self.links.items()},
        }
        with self.store.transaction():
            self.store.put("topology", payload)

    def get_engine(self, switch_id: str | None = None) -> Engine:
        sid = switch_id or self.PRIMARY
        eng = self.engines.get(sid)
        require(eng is not None, "Switch not found", 404)
        return eng

    def get_adapter(self, switch_id: str | None = None) -> SnmpAdapter:
        sid = switch_id or self.PRIMARY
        adapter = self.adapters.get(sid)
        require(adapter is not None, "Switch not found", 404)
        return adapter

    def _next_switch_id(self) -> str:
        n = 2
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
        n = len(self.switch_order) + 1
        while f"Switch {n}" in used:
            n += 1
        return f"Switch {n}"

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
        if len(self.switch_order) == 1 and not self.links and not self._last_stp and not self._last_transit:
            if not self.engines[self.PRIMARY].state.link_peers and not self.engines[self.PRIMARY].state.stp_state:
                return

        # Prune any links whose port disappeared (e.g., via port-delete).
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

        op_up, stp_state, _, switch_stp, link_stp = compute_stp_details(self.engines, self.links, down_switches=down_switches)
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
                    neighbor = {
                        "chassis_mac": peer_cfg.switch.base_mac,
                        "port_name": peer_port.name,
                        "port_desc": peer_port.alias or peer_port.name,
                        "sys_name": peer_cfg.switch.name,
                        "sys_descr": peer_cfg.switch.identity.sys_descr,
                        "management_ip": effective_management_ip(peer_cfg),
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
                    "peer_switch_up": peer_sid not in down_switches,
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

        for sid in self.switch_order:
            eng = self.engines[sid]
            desired = desired_by_switch[sid]
            desired_stp = switch_stp[sid]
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

        self._last_stp = stp_state
        self._last_transit = new_transit

        # Propagate active local (non-link) FDB entries immediately when a link
        # becomes forwarding (without a simultaneous failover flush) or trunk VLANs expand.
        if propagate_existing and not boot and not flush_ports_by_switch and (newly_forwarding or expanded_transit) and self.links:
            local_entries: list[tuple[int, str, str, str, int, int]] = []
            for sid in self.switch_order:
                st = self.engines[sid].state
                for row in st.fdb.values():
                    if row["port_id"] in st.link_peers or row["expires_at_ms"] <= st.sim_ms:
                        continue
                    local_entries.append((row["last_seen_ms"], sid, row["port_id"], row["mac"], row["vid"], 0))
            if local_entries:
                await self._propagate_emitted(local_entries, count_traffic=False)

    def _shared_library_payload(self, src_cfg: Configuration, *, changed_endpoints=(), restart_supplicant=None) -> dict:
        return {
            "endpoints": {k: v.model_dump(mode="json") for k, v in src_cfg.endpoints.items()},
            "materials": {k: v.model_dump(mode="json") for k, v in src_cfg.radius.materials.items()},
            "templates": {k: v.model_dump(mode="json") for k, v in src_cfg.radius.templates.items()},
            "changed_endpoints": list(changed_endpoints),
            "restart_supplicant": list(restart_supplicant) if restart_supplicant else None,
        }

    async def execute_mutation(
        self,
        switch_id: str | None,
        action: str,
        payload: dict,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        """Execute a switch mutation with topology-wide shared library sync and cross-switch attach moves."""
        sid = switch_id or self.PRIMARY
        eng = self.get_engine(sid)

        if action == "endpoint-delete":
            eid = payload["id"]
            for other_sid in self.switch_order:
                if other_sid == sid:
                    continue
                other_eng = self.engines[other_sid]
                if eid in other_eng.state.cfg.attachments:
                    pid = other_eng.state.cfg.attachments[eid]
                    pname = other_eng.state.cfg.ports[pid].name if pid in other_eng.state.cfg.ports else pid
                    require(False, f"Disconnect the endpoint from {other_eng.state.cfg.switch.name} ({pname}) before deleting it")

        is_replay = bool(key and key in eng.idempotency)

        if action == "attach" and len(self.switch_order) > 1:
            eid = payload["id"]
            pid = payload["port_id"]
            if not is_replay:
                # Validate target switch preconditions before detaching from another switch.
                require(expected is None or expected == eng.state.revision, "Stale state revision; reload and retry")
                require(expected_config is None or expected_config == eng.state.configuration_revision,
                        "Configuration changed while editing; reload and retry")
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

        result = await eng.execute(action, payload, expected, key, expected_config)

        if not is_replay and action in ("detach", "source-authentication") and len(self.switch_order) > 1:
            eid = payload["id"]
            for other_sid in self.switch_order:
                if other_sid == sid:
                    continue
                other_eng = self.engines[other_sid]
                if eid in other_eng.state.cfg.attachments:
                    await other_eng.execute(action, payload)
                    await self.adapters[other_sid]._reconcile()
                    await other_eng.dynamic.reconcile()

        if not is_replay and action in self.SHARED_LIBRARY_ACTIONS and len(self.switch_order) > 1:
            changed_endpoints: list[str] = []
            restart_supplicant = None
            if action in ("endpoint-create", "endpoint-clone"):
                if result and result.get("id"):
                    changed_endpoints.append(result["id"])
            elif action in ("endpoint-edit", "endpoint-delete"):
                changed_endpoints.append(payload["id"])
            elif action == "source-supplicant-save":
                changed_endpoints.append(payload["id"])
                if payload.get("restart"):
                    restart_supplicant = (payload["id"], payload["source_id"])
            elif action in ("radius-material-save", "radius-material-complete-csr"):
                mid = (result or {}).get("id") or payload.get("id")
                if mid:
                    changed_endpoints = [
                        eid for eid, ep in eng.state.cfg.endpoints.items()
                        if any(
                            src.supplicant and mid in (src.supplicant.trust_id, src.supplicant.client_identity_id)
                            for src in ep.sources
                        )
                    ]
            sync_payload = self._shared_library_payload(
                eng.state.cfg,
                changed_endpoints=changed_endpoints,
                restart_supplicant=restart_supplicant,
            )
            for other_sid in self.switch_order:
                if other_sid == sid:
                    continue
                await self.engines[other_sid].execute("sync-shared-library", sync_payload)
        return result

    async def copy_switch_settings(
        self,
        target_switch_id: str,
        source_switch_id: str,
        *,
        snmp: bool = False,
        radius: bool = False,
        expected=None,
        key=None,
        expected_config=None,
    ) -> dict:
        require(snmp or radius, "Choose SNMP access, RADIUS settings, or both to copy", 422)
        require(target_switch_id != source_switch_id, "Source and destination switches must be different", 422)
        src_eng = self.get_engine(source_switch_id)
        dst_eng = self.get_engine(target_switch_id)
        src_cfg = src_eng.state.cfg
        dst_cfg = dst_eng.state.cfg
        payload: dict = {"source_switch_id": source_switch_id, "snmp": bool(snmp), "radius": bool(radius)}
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
        result = await dst_eng.execute("switch-copy-settings", payload, expected, key, expected_config)
        await self.adapters[target_switch_id]._reconcile()
        await dst_eng.dynamic.reconcile()
        return result

    async def create_switch(self, payload: dict) -> dict:
        require(len(self.switch_order) < MAX_SWITCHES, f"Switch limit reached ({MAX_SWITCHES})", 429)
        sid = payload.get("id")
        if sid is not None:
            sid = str(sid).strip()
            require(bool(SWITCH_ID_RE.fullmatch(sid)) and sid != self.PRIMARY,
                    "Switch ID must be 1–64 alphanumeric/dash/underscore characters and not 'default'", 422)
            require(sid not in self.engines, "Switch ID already exists", 409)
        else:
            sid = self._next_switch_id()

        port_count = payload.get("port_count", 8)
        require(type(port_count) is int and 0 <= port_count <= 256, "Port count must be 0–256", 422)
        cfg = initial_configuration(port_count)
        primary_cfg = self.engines[self.PRIMARY].state.cfg
        cfg.paused = primary_cfg.paused
        cfg.endpoints = copy.deepcopy(primary_cfg.endpoints)
        cfg.radius.materials = copy.deepcopy(primary_cfg.radius.materials)
        cfg.radius.templates = copy.deepcopy(primary_cfg.radius.templates)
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

        # Re-validate complete Configuration before persisting anything.
        cfg = Configuration.model_validate(cfg.model_dump(mode="json"))

        scoped = self.store.scoped(sid)
        eng = Engine(cfg, scoped)
        eng.state.sim_ms = self.engines[self.PRIMARY].state.sim_ms
        adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock, on_set_commit=self._on_snmp_set_commit)
        self.switch_order.append(sid)
        self.engines[sid] = eng
        self.adapters[sid] = adapter
        try:
            self._persist_topology()
        except Exception:
            self.switch_order.remove(sid)
            self.engines.pop(sid, None)
            self.adapters.pop(sid, None)
            raise
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return {"id": sid, "name": cfg.switch.name}

    async def delete_switch(self, switch_id: str) -> dict:
        require(switch_id != self.PRIMARY, "Primary switch cannot be deleted", 409)
        eng = self.get_engine(switch_id)
        adapter = self.adapters[switch_id]

        # Remove links connected to this switch first so peers drop carrier cleanly.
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

        with self.store.transaction():
            self.store.delete_switch_data(switch_id)
            self.store.put("topology", {
                "schema_version": 1,
                "switches": list(self.switch_order),
                "links": {lid: link.model_dump(mode="json") for lid, link in self.links.items()},
            })

        await self.reconcile_topology()
        return {"id": switch_id, "removed_links": removed_links}

    async def reboot_switch(self, switch_id: str, expected=None, key=None, expected_config=None) -> dict:
        eng = self.get_engine(switch_id)
        adapter = self.get_adapter(switch_id)
        has_links = any(l.a_switch_id == switch_id or l.b_switch_id == switch_id for l in self.links.values())

        # Check revisions/idempotency inside engine.execute first; only bounce peers
        # if reboot actually commits a new state.
        previous = eng.state
        if has_links:
            # Drop carrier on peers while this switch reboots (flushes peer FDB & LLDP).
            # Check optimistic revision preconditions before disturbing peers.
            require(expected is None or expected == previous.revision, "Stale state revision; reload and retry")
            require(expected_config is None or expected_config == previous.configuration_revision,
                    "Configuration changed while editing; reload and retry")
            if not (key and key in eng.idempotency):
                await self.reconcile_topology(down_switches=frozenset({switch_id}))

        result = await eng.execute("reboot", {}, expected, key, expected_config)
        if eng.state is not previous:
            await adapter._close_async()
            adapter.configured = {}
            adapter.cold_sent = False
            if has_links:
                await self.reconcile_topology(propagate_existing=False)
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return result

    async def create_link(self, payload: dict) -> dict:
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
                        await target_eng.execute("port-edit", {"id": target_pid, "patch": {"admitted": admitted, "forbidden": forbidden}})

        self.links[link.id] = link
        try:
            self._persist_topology()
        except Exception:
            self.links.pop(link.id, None)
            raise
        await self.reconcile_topology()
        return self.link_snapshot(link.id)

    async def edit_link(self, link_id: str, patch: dict) -> dict:
        existing = self.links.get(link_id)
        require(existing is not None, "Link not found", 404)
        require(not set(patch) - {"admin_up", "speed_mbps", "stp_blocked", "label"}, "Unsupported link field", 422)
        updated = Link.model_validate({**existing.model_dump(), **patch})
        self.links[link_id] = updated
        try:
            self._persist_topology()
        except Exception:
            self.links[link_id] = existing
            raise
        await self.reconcile_topology()
        return self.link_snapshot(link_id)

    async def delete_link(self, link_id: str) -> dict:
        existing = self.links.get(link_id)
        require(existing is not None, "Link not found", 404)
        del self.links[link_id]
        try:
            self._persist_topology()
        except Exception:
            self.links[link_id] = existing
            raise
        await self.reconcile_topology()
        return {"id": link_id}

    def link_snapshot(self, link_id: str) -> dict:
        op_up, stp_state, _ = compute_stp(self.engines, self.links)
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
        }

    def topology_snapshot(self) -> dict:
        op_up, stp_state, roots = compute_stp(self.engines, self.links)
        switches = []
        endpoint_attachments = {}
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
                "primary": sid == self.PRIMARY,
                "name": cfg.switch.name,
                "description": cfg.switch.description,
                "base_mac": cfg.switch.base_mac,
                "management_ip": cfg.switch.management_ip,
                "effective_management_ip": effective_management_ip(cfg),
                "lldp_enabled": cfg.switch.lldp_enabled,
                "sys_object_id": cfg.switch.identity.sys_object_id,
                "snmp": cfg.snmp.model_dump(mode="json"),
                "snmp_status": status,
                "has_snmp_access": bool(cfg.credentials or cfg.switch.identity.sys_object_id),
                "has_radius_settings": has_radius,
                "port_count": len(cfg.ports),
                "ports_up": up_ports,
                "vlan_count": len(cfg.vlans),
                "endpoint_count": len(cfg.endpoints),
                "fdb_count": len(s.fdb),
                "lldp_neighbor_count": len(eng.lldp_snapshot()),
                "stp_root_switch_id": roots.get(sid, sid),
                "is_stp_root": roots.get(sid, sid) == sid,
                "revision": s.revision,
                "configuration_revision": s.configuration_revision,
                "unsaved": s.configuration_dirty,
                "uptime": s.uptime(),
            })
        primary = self.engines[self.PRIMARY].state
        return {
            "switches": switches,
            "links": [self._format_link(link, op_up, stp_state) for link in self.links.values()],
            "endpoint_attachments": endpoint_attachments,
            "paused": primary.cfg.paused,
            "simulation_ms": primary.sim_ms,
        }

    def _is_waiting_advance(self, switch_id: str) -> bool:
        st = self.engines[switch_id].state
        return bool(st.radius_attempts or (st.advance_operation and st.advance_operation["status"] == "waiting"))

    async def execute_clock(self, switch_id: str, action: str, payload: dict, expected=None, key=None, expected_config=None) -> dict:
        """Synchronize pause/resume/advance across all switches and propagate FDB over links."""
        if len(self.switch_order) == 1 and not self.links:
            return await self.engines[self.PRIMARY].execute(action, payload, expected, key, expected_config)

        target_sid = switch_id or self.PRIMARY
        if action in ("pause", "resume"):
            res = await self.engines[target_sid].execute(action, payload, expected, key, expected_config)
            for sid in self.switch_order:
                if sid != target_sid and self.engines[sid].state.cfg.paused != (action == "pause"):
                    await self.engines[sid].execute(action, {})
            return res

        if action == "advance":
            is_auto = bool(payload.get("automatic"))
            emitted: list[tuple[int, str, str, str, int, int]] = []
            res = None
            if not (is_auto and self._is_waiting_advance(target_sid)):
                local_emitted = []
                res = await self.engines[target_sid].execute(action, payload, expected, key, expected_config, _emitted=local_emitted)
                for frame_ms, pid, addr, vid, octets in local_emitted:
                    emitted.append((frame_ms, target_sid, pid, addr, vid, octets))
            for sid in self.switch_order:
                if sid == target_sid or self._is_waiting_advance(sid):
                    continue
                peer_emitted = []
                peer_payload = {"duration_ms": payload["duration_ms"], **({"automatic": True} if is_auto else {})}
                await self.engines[sid].execute("advance", peer_payload, _emitted=peer_emitted)
                for frame_ms, pid, addr, vid, octets in peer_emitted:
                    emitted.append((frame_ms, sid, pid, addr, vid, octets))
            if emitted and self.links:
                await self._propagate_emitted(emitted)
            if res is None:
                st = self.engines[target_sid].state
                res = dict(revision=st.revision, configuration_revision=st.configuration_revision,
                           simulation_ms=st.sim_ms, advance=self.engines[target_sid].advance_status())
            return res

        return await self.engines[target_sid].execute(action, payload, expected, key, expected_config)

    async def _propagate_emitted(self, emitted: list[tuple[int, str, str, str, int, int]], *, count_traffic: bool = True):
        """Loop-free BFS propagation of admitted endpoint frames across forwarding links."""
        _, stp_state, _ = compute_stp(self.engines, self.links)
        fwd_adj: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for lid, link in self.links.items():
            if stp_state.get(lid) != "forwarding":
                continue
            fwd_adj[link.a_switch_id].append((link.a_port_id, link.b_switch_id, link.b_port_id))
            fwd_adj[link.b_switch_id].append((link.b_port_id, link.a_switch_id, link.a_port_id))
        if not fwd_adj:
            return

        arrivals: dict[str, list[tuple[int, str, str, int, int]]] = defaultdict(list)
        discards: dict[str, list[tuple[str, int]]] = defaultdict(list)
        egress: dict[str, list[tuple[str, int]]] = defaultdict(list)

        # Process chronologically by age-from-step-end so independent switch reboots
        # (different local sim_ms origins) still map accurately onto each peer's clock.
        emitted.sort(key=lambda item: self.engines[item[1]].state.sim_ms - item[0], reverse=True)
        for frame_ms, origin_sid, origin_pid, mac_addr, origin_vid, octets in emitted:
            offset_from_end = max(0, self.engines[origin_sid].state.sim_ms - frame_ms)
            visited = {origin_sid}
            queue = deque([(origin_sid, origin_pid, origin_vid)])
            while queue:
                cur_sid, in_pid, cur_vid = queue.popleft()
                cur_cfg = self.engines[cur_sid].state.cfg
                for out_pid, nxt_sid, nxt_in_pid in fwd_adj.get(cur_sid, ()):
                    if out_pid == in_pid or nxt_sid in visited:
                        continue
                    out_port = cur_cfg.ports.get(out_pid)
                    if out_port is None:
                        continue
                    if cur_vid not in cur_cfg.vlans or cur_vid not in out_port.admitted or cur_vid in out_port.forbidden:
                        continue
                    if count_traffic:
                        egress[cur_sid].append((out_pid, octets))
                    is_untagged = cur_vid in out_port.untagged
                    nxt_eng = self.engines[nxt_sid]
                    nxt_cfg = nxt_eng.state.cfg
                    nxt_port = nxt_cfg.ports.get(nxt_in_pid)
                    if nxt_port is None:
                        continue
                    nxt_vid = nxt_port.pvid if is_untagged else cur_vid
                    if (nxt_port.authentication.control == "force-unauthorized"
                            or nxt_vid not in nxt_cfg.vlans
                            or nxt_vid not in nxt_port.admitted
                            or nxt_vid in nxt_port.forbidden):
                        if count_traffic:
                            discards[nxt_sid].append((nxt_in_pid, octets))
                        continue
                    peer_frame_ms = max(0, nxt_eng.state.sim_ms - offset_from_end)
                    arrivals[nxt_sid].append((peer_frame_ms, nxt_in_pid, mac_addr, nxt_vid, octets))
                    visited.add(nxt_sid)
                    queue.append((nxt_sid, nxt_in_pid, nxt_vid))

        for sid in set(arrivals) | set(discards) | set(egress):
            await self.engines[sid].execute(
                "propagate-frames",
                {
                    "arrivals": arrivals.get(sid, []),
                    "discards": discards.get(sid, []),
                    "egress": egress.get(sid, []),
                    "count_traffic": count_traffic,
                },
            )

    def export_scenario(self, *, force_v2=False) -> dict:
        if not force_v2 and len(self.switch_order) == 1 and not self.links:
            return self.engines[self.PRIMARY].export()
        switches = {}
        for sid in self.switch_order:
            c = self.engines[sid].state.cfg.model_dump(mode="json")
            for port in c["ports"].values():
                port.pop("authentication")
            for ep in c["endpoints"].values():
                for src in ep["sources"]:
                    src.pop("supplicant")
            switches[sid] = {
                "name": c["switch"]["name"],
                "description": c["switch"]["description"],
                "contact": c["switch"]["contact"],
                "location": c["switch"]["location"],
                "base_mac": c["switch"]["base_mac"],
                "management_ip": c["switch"]["management_ip"],
                "lldp_enabled": c["switch"]["lldp_enabled"],
                "lab_settings": {k: c["switch"][k] for k in ("legacy_vlan", "aging_seconds")},
                "ports": c["ports"],
                "vlans": c["vlans"],
                "endpoints": c["endpoints"],
                "attachments": c["attachments"],
            }
        return {
            "schema_version": 2,
            "paused": self.engines[self.PRIMARY].state.cfg.paused,
            "switches": switches,
            "links": {lid: link.model_dump(mode="json") for lid, link in self.links.items()},
        }

    async def import_scenario(self, scenario: dict, *, switch_id: str | None = None,
                              expected=None, key=None, expected_config=None) -> dict:
        if isinstance(scenario, dict) and scenario.get("schema_version") == 2:
            return await self._import_v2(scenario, expected=expected, expected_config=expected_config)
        # v1 single-switch import: validate and preserve exact existing behavior.
        sid = switch_id or self.PRIMARY
        eng = self.get_engine(sid)
        if len(self.switch_order) > 1 and isinstance(scenario, dict) and isinstance(scenario.get("endpoints"), dict):
            # Keep endpoints currently attached to other switches in the shared library.
            other_attached_eps = {}
            for other_sid in self.switch_order:
                if other_sid == sid:
                    continue
                other_cfg = self.engines[other_sid].state.cfg
                for eid in other_cfg.attachments:
                    if eid not in scenario["endpoints"] and eid in other_cfg.endpoints:
                        ep_dump = other_cfg.endpoints[eid].model_dump(mode="json")
                        for src in ep_dump["sources"]:
                            src.pop("supplicant", None)
                        other_attached_eps[eid] = ep_dump
            if other_attached_eps:
                scenario = {**scenario, "endpoints": {**scenario["endpoints"], **other_attached_eps}}
        result = await eng.execute("import", scenario, expected, key, expected_config)
        if len(self.switch_order) > 1:
            sync_payload = self._shared_library_payload(eng.state.cfg, changed_endpoints=list(eng.state.cfg.endpoints))
            for other_sid in self.switch_order:
                if other_sid != sid:
                    await self.engines[other_sid].execute("sync-shared-library", sync_payload)
        await self.reconcile_topology()
        return result

    async def _import_v2(self, scenario: dict, *, expected=None, expected_config=None) -> dict:
        primary = self.engines[self.PRIMARY]
        require(expected is None or expected == primary.state.revision, "Stale state revision; reload and retry")
        require(expected_config is None or expected_config == primary.state.configuration_revision,
                "Configuration changed while editing; reload and retry")
        require(set(scenario) == {"schema_version", "paused", "switches", "links"} and scenario["schema_version"] == 2,
                "Invalid v2 topology scenario; deployment settings cannot be imported", 422)
        raw_switches = scenario["switches"]
        raw_links = scenario["links"]
        require(isinstance(raw_switches, dict) and self.PRIMARY in raw_switches and len(raw_switches) <= MAX_SWITCHES,
                "Topology scenario must contain a 'default' switch and at most 64 switches", 422)
        require(isinstance(raw_links, dict) and len(raw_links) <= MAX_LINKS, "Invalid topology links", 422)
        paused = bool(scenario["paused"])

        # Shared lab library: preserve canonical materials/templates/supplicants across switches
        # and unify imported endpoints across all switch entries.
        canonical_cfg = primary.state.cfg
        shared_materials = {k: v.model_dump(mode="json") for k, v in canonical_cfg.radius.materials.items()}
        shared_templates = {k: v.model_dump(mode="json") for k, v in canonical_cfg.radius.templates.items()}
        saved_supplicants = {}
        for eng in self.engines.values():
            for eid, ep in eng.state.cfg.endpoints.items():
                for src in ep.sources:
                    if src.supplicant is not None:
                        saved_supplicants.setdefault((eid, src.id), src.supplicant.model_dump(mode="json"))

        # Validate every switch candidate and unify shared endpoints BEFORE touching live state.
        candidates: dict[str, Configuration] = {}
        allowed_sw_keys = {
            "name", "description", "contact", "location", "base_mac", "management_ip",
            "lldp_enabled", "lab_settings", "ports", "vlans", "endpoints", "attachments",
        }
        unified_endpoints: dict[str, dict] = {}
        claimed_attachments: set[str] = set()
        ordered_sids = [self.PRIMARY] + [sid for sid in raw_switches if sid != self.PRIMARY]
        for sid in ordered_sids:
            entry = raw_switches[sid]
            require(isinstance(sid, str) and (sid == self.PRIMARY or bool(SWITCH_ID_RE.fullmatch(sid))),
                    f"Invalid switch ID in scenario: {sid!r}", 422)
            require(isinstance(entry, dict) and set(entry) <= allowed_sw_keys and
                    {"ports", "vlans", "endpoints", "attachments", "lab_settings"} <= set(entry),
                    f"Invalid switch entry for {sid}", 422)
            require(isinstance(entry["lab_settings"], dict) and set(entry["lab_settings"]) == {"legacy_vlan", "aging_seconds"},
                    f"Invalid lab settings for {sid}", 422)
            require(isinstance(entry["ports"], dict) and isinstance(entry["endpoints"], dict) and isinstance(entry["attachments"], dict),
                    f"Invalid ports, endpoints, or attachments for {sid}", 422)
            for eid in entry["attachments"]:
                require(eid not in claimed_attachments, "An endpoint cannot be attached to multiple switches", 422)
                claimed_attachments.add(eid)
            for eid, efields in entry["endpoints"].items():
                require(isinstance(efields, dict) and isinstance(efields.get("sources", []), list),
                        "Invalid endpoint shape", 422)
                ep_copy = copy.deepcopy(efields)
                for sfields in ep_copy.get("sources", []):
                    require(isinstance(sfields, dict) and "supplicant" not in sfields,
                            "Scenario cannot contain supplicant security settings", 422)
                    prof = saved_supplicants.get((eid, sfields.get("id")))
                    if prof is not None:
                        sfields["supplicant"] = copy.deepcopy(prof)
                unified_endpoints.setdefault(eid, ep_copy)

        for sid in ordered_sids:
            entry = raw_switches[sid]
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
                "endpoints": copy.deepcopy(unified_endpoints),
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
            for ep in ((link.a_switch_id, link.a_port_id), (link.b_switch_id, link.b_port_id)):
                require(ep not in booked_ports, "Port cannot belong to multiple links", 422)
                booked_ports.add(ep)
            parsed_links[lid] = link

        # Apply validated topology: remove vanished secondary switches, update/create switches, install links.
        removed = [sid for sid in list(self.switch_order) if sid != self.PRIMARY and sid not in candidates]
        for sid in removed:
            await self.adapters[sid]._close_async()
            await self.engines[sid].dynamic.close()
            await self.engines[sid].close_radius()
            self.switch_order.remove(sid)
            del self.engines[sid]
            del self.adapters[sid]
            with self.store.transaction():
                self.store.delete_switch_data(sid)

        for sid, cfg in candidates.items():
            if sid in self.engines:
                eng = self.engines[sid]
                async with eng.lock:
                    s = copy.deepcopy(eng.state)
                    s.cfg = cfg.model_copy(deep=True)
                    s.reset_operational()
                    s.event("scenario-import")
                    s.revision += 1
                    s.configuration_revision += 1
                    from .storage import split_configuration, reconciled_startup
                    lab, logical = split_configuration(s.cfg)
                    s.configuration_dirty = logical != reconciled_startup(s.startup, lab["ports"])
                    if eng.store:
                        eng.store.commit(s, eng.idempotency, durable=True, save_startup=False)
                    eng.state = s
            else:
                scoped = self.store.scoped(sid)
                eng = Engine(cfg, scoped)
                adapter = SnmpAdapter(eng, scoped, io_lock=self.io_lock, on_set_commit=self._on_snmp_set_commit)
                self.switch_order.append(sid)
                self.engines[sid] = eng
                self.adapters[sid] = adapter

        self.links = parsed_links
        self._last_stp = {}
        self._last_transit = {}
        self._persist_topology()
        await self.reconcile_topology()
        await self.reconcile_all_adapters()
        return {
            "revision": primary.state.revision,
            "configuration_revision": primary.state.configuration_revision,
            "simulation_ms": primary.state.sim_ms,
            "switches": len(self.switch_order),
            "links": len(self.links),
        }

    async def background_tick(self, elapsed_ms: int, now: float, last_bind_retry: float) -> float:
        """Service all switches on the 10Hz background loop with zero idle commits."""
        retry_due = now - last_bind_retry >= 1.0
        did_retry = False
        continued_emitted: list[tuple[int, str, str, str, int, int]] = []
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
            await eng.continue_advance(_emitted=local_emitted)
            for frame_ms, pid, addr, vid, octets in local_emitted:
                continued_emitted.append((frame_ms, sid, pid, addr, vid, octets))

        if continued_emitted and self.links:
            await self._propagate_emitted(continued_emitted)

        if not self.engines[self.PRIMARY].storage_fault and not self.engines[self.PRIMARY].state.cfg.paused:
            await self.execute_clock(self.PRIMARY, "advance", {"duration_ms": max(1, min(elapsed_ms, 60000)), "automatic": True})

        for sid in list(self.switch_order):
            if not self.engines[sid].storage_fault:
                await self.adapters[sid].drain_one()

        return now if did_retry else last_bind_retry

    async def close_secondary(self, step):
        """Close secondary switches cleanly during application shutdown."""
        for sid in list(self.switch_order):
            if sid == self.PRIMARY:
                continue
            eng = self.engines[sid]
            adapter = self.adapters[sid]
            await step(eng.dynamic.close)
            await step(eng.close_radius)
            await step(adapter.close)
