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
    effective_management_ip,
    initial_configuration,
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


def compute_stp(engines, links, *, down_switches=frozenset()):
    """Compute operational status and deterministic loop-free spanning tree states.

    Returns (op_up_by_link, stp_state_by_link, root_by_switch).
    stp_state is 'forwarding', 'blocking', or 'down'.
    """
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

    # Find connected components over active non-manually-blocked links and run
    # deterministic Dijkstra from each component's lowest-MAC Root Bridge.
    visited_comp = set()
    tree_links = set()
    root_by_switch = {}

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
        if len(comp) < 2:
            continue
        # Priority key: (path_cost, parent_mac, parent_id, parent_bp, child_bp, link_id, child_id)
        settled = {root: 0}
        heap = []
        root_mac = engines[root].state.cfg.switch.base_mac
        for nxt, lid, cost, r_bp, n_bp in adj[root]:
            heapq.heappush(heap, (cost, root_mac, root, r_bp, n_bp, lid, nxt))
        while heap:
            dist, _, _, _, _, lid, node = heapq.heappop(heap)
            if node in settled:
                continue
            settled[node] = dist
            tree_links.add(lid)
            node_mac = engines[node].state.cfg.switch.base_mac
            for nxt, nxt_lid, cost, cur_bp, nxt_bp in adj[node]:
                if nxt not in settled:
                    heapq.heappush(heap, (dist + cost, node_mac, node, cur_bp, nxt_bp, nxt_lid, nxt))

    for lid, is_up in op_up.items():
        if lid not in stp_state:
            stp_state[lid] = "forwarding" if lid in tree_links else "blocking"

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


class Topology:
    """Owns N virtual switches (Engine + SnmpAdapter) and inter-switch links in one process."""

    PRIMARY = "default"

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

    def _next_base_mac(self) -> str:
        used = {eng.state.cfg.switch.base_mac.lower() for eng in self.engines.values()}
        n = 2
        while True:
            candidate = f"02:00:00:00:{(n >> 8) & 0xff:02x}:{n & 0xff:02x}"
            if candidate not in used:
                return candidate
            n += 1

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

    async def reconcile_topology(self, *, boot=False, down_switches=frozenset()):
        """Synchronize coupled link carrier, deterministic STP, LLDP neighbors, and FDB."""
        if len(self.switch_order) == 1 and not self.links and not self._last_stp and not self._last_transit:
            if not self.engines[self.PRIMARY].state.link_peers:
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

        op_up, stp_state, _ = compute_stp(self.engines, self.links, down_switches=down_switches)
        desired_by_switch: dict[str, dict[str, dict]] = {sid: {} for sid in self.switch_order}
        flush_ports_by_switch: dict[str, set[str]] = defaultdict(set)
        flush_vlans_by_switch: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        new_transit: dict[tuple[str, str], set[int]] = {}

        for lid, link in self.links.items():
            st = stp_state[lid]
            prev_st = self._last_stp.get(lid)
            both_up = op_up[lid]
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
                desired_by_switch[loc_sid][loc_pid] = {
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
                    "lldp_neighbor": neighbor,
                }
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

        for sid in self.switch_order:
            eng = self.engines[sid]
            desired = desired_by_switch[sid]
            f_ports = sorted(flush_ports_by_switch.get(sid, ()))
            f_vlans = {pid: sorted(vids) for pid, vids in flush_vlans_by_switch.get(sid, {}).items() if vids}
            if not _link_peer_equal(desired, eng.state.link_peers) or f_ports or f_vlans:
                await eng.execute(
                    "sync-topology",
                    {"link_peers": desired, "flush_ports": f_ports, "flush_port_vlans": f_vlans, "boot": boot},
                )

        self._last_stp = stp_state
        self._last_transit = new_transit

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
        cfg.paused = self.engines[self.PRIMARY].state.cfg.paused
        cfg.switch.name = payload.get("name") or self._next_switch_name()
        cfg.switch.base_mac = payload.get("base_mac") or self._next_base_mac()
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
        if coa_host := (os.environ.get("SWITCHLAB_COA_DEFAULT_HOST") or "").strip():
            dynamic = cfg.radius.dynamic_authorization
            cfg.radius.dynamic_authorization = type(dynamic).model_validate({**dynamic.model_dump(), "host": coa_host})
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
                await self.reconcile_topology()
        await adapter._reconcile()
        await eng.dynamic.reconcile()
        return result

    async def create_link(self, payload: dict) -> dict:
        require(len(self.links) < MAX_LINKS, f"Link limit reached ({MAX_LINKS})", 429)
        link = Link.model_validate(payload)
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
        for sid in self.switch_order:
            eng = self.engines[sid]
            s = eng.state
            cfg = s.cfg
            status = self.adapters[sid].status()
            up_ports = sum(1 for pid in cfg.ports if s.up(pid))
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
            "paused": primary.cfg.paused,
            "simulation_ms": primary.sim_ms,
        }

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
            emitted: list[tuple[int, str, str, str, int, int]] = []
            local_emitted = []
            res = await self.engines[target_sid].execute(action, payload, expected, key, expected_config, _emitted=local_emitted)
            for frame_ms, pid, addr, vid, octets in local_emitted:
                emitted.append((frame_ms, target_sid, pid, addr, vid, octets))
            for sid in self.switch_order:
                if sid == target_sid:
                    continue
                peer_emitted = []
                peer_payload = {"duration_ms": payload["duration_ms"], **({"automatic": True} if payload.get("automatic") else {})}
                await self.engines[sid].execute("advance", peer_payload, _emitted=peer_emitted)
                for frame_ms, pid, addr, vid, octets in peer_emitted:
                    emitted.append((frame_ms, sid, pid, addr, vid, octets))
            if emitted and self.links:
                await self._propagate_emitted(emitted)
            return res

        return await self.engines[target_sid].execute(action, payload, expected, key, expected_config)

    async def _propagate_emitted(self, emitted: list[tuple[int, str, str, str, int, int]]):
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
                        discards[nxt_sid].append((nxt_in_pid, octets))
                        continue
                    peer_frame_ms = max(0, nxt_eng.state.sim_ms - offset_from_end)
                    arrivals[nxt_sid].append((peer_frame_ms, nxt_in_pid, mac_addr, nxt_vid, octets))
                    visited.add(nxt_sid)
                    queue.append((nxt_sid, nxt_in_pid, nxt_vid))

        for sid in set(arrivals) | set(discards):
            await self.engines[sid].execute(
                "propagate-frames",
                {"arrivals": arrivals.get(sid, []), "discards": discards.get(sid, [])},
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
        eng = self.get_engine(switch_id)
        result = await eng.execute("import", scenario, expected, key, expected_config)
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

        # Validate every switch candidate and every link BEFORE touching live state.
        candidates: dict[str, Configuration] = {}
        allowed_sw_keys = {
            "name", "description", "contact", "location", "base_mac", "management_ip",
            "lldp_enabled", "lab_settings", "ports", "vlans", "endpoints", "attachments",
        }
        for sid, entry in raw_switches.items():
            require(isinstance(sid, str) and (sid == self.PRIMARY or bool(SWITCH_ID_RE.fullmatch(sid))),
                    f"Invalid switch ID in scenario: {sid!r}", 422)
            require(isinstance(entry, dict) and set(entry) <= allowed_sw_keys and
                    {"ports", "vlans", "endpoints", "attachments", "lab_settings"} <= set(entry),
                    f"Invalid switch entry for {sid}", 422)
            require(isinstance(entry["lab_settings"], dict) and set(entry["lab_settings"]) == {"legacy_vlan", "aging_seconds"},
                    f"Invalid lab settings for {sid}", 422)
            require(isinstance(entry["ports"], dict) and isinstance(entry["endpoints"], dict),
                    f"Invalid ports or endpoints for {sid}", 422)
            imported = copy.deepcopy(entry)
            existing_eng = self.engines.get(sid)
            if existing_eng is not None:
                base_cfg = existing_eng.state.cfg.model_dump(mode="json")
                saved_auth = {pid: p.authentication.model_dump() for pid, p in existing_eng.state.cfg.ports.items()}
                saved_supplicants = {
                    (eid, src.id): src.supplicant.model_dump() if src.supplicant else None
                    for eid, ep in existing_eng.state.cfg.endpoints.items() for src in ep.sources
                }
            else:
                base_cfg = initial_configuration(0).model_dump(mode="json")
                base_cfg["snmp"]["host"] = _default_snmp_listen_host(
                    imported.get("management_ip"), base_cfg["snmp"]["host"]
                )
                if coa_host := (os.environ.get("SWITCHLAB_COA_DEFAULT_HOST") or "").strip():
                    base_cfg["radius"]["dynamic_authorization"]["host"] = coa_host
                saved_auth = {}
                saved_supplicants = {}

            for pid, pfields in imported["ports"].items():
                require(isinstance(pfields, dict) and "authentication" not in pfields,
                        "Scenario cannot contain port authentication settings", 422)
                if pid in saved_auth:
                    pfields["authentication"] = saved_auth[pid]
            for eid, efields in imported["endpoints"].items():
                require(isinstance(efields, dict) and isinstance(efields.get("sources", []), list),
                        "Invalid endpoint shape", 422)
                for sfields in efields.get("sources", []):
                    require(isinstance(sfields, dict) and "supplicant" not in sfields,
                            "Scenario cannot contain supplicant security settings", 422)
                    prof = saved_supplicants.get((eid, sfields.get("id")))
                    if prof is not None:
                        sfields["supplicant"] = prof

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
                "endpoints": imported["endpoints"],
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
            await eng.continue_advance()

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
