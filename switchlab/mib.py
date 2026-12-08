"""Numeric, typed MIB projections. No simulation state is mutated by polling."""
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
import ipaddress
import time
import uuid

from pysnmp.proto import rfc1902 as a, rfc1905 as exceptions

from .models import (
    Configuration,
    Vlan,
    effective_management_ip,
    lldp_basic_tlv_bits,
    lldp_dot3_tlv_bits,
    port_mac_bytes,
    resolve_lldp_port_desc,
    resolve_lldp_port_id,
    switch_l3_interfaces,
)


def oid(value):
    if type(value) is tuple:
        return value
    return tuple(int(x) for x in value.split(".")) if isinstance(value, str) else tuple(value)


CURRENT = oid("1.3.6.1.2.1.17.7.1.4.2.1")
SYS_UPTIME = oid("1.3.6.1.2.1.1.3.0")
STP_TIME_SINCE_CHANGE = oid("1.3.6.1.2.1.17.2.3.0")
STP_DEFAULT_PRIORITY = 32768
STP_PORT_PRIORITY = 128


def _bridge_id(base_mac: str, priority: int = STP_DEFAULT_PRIORITY) -> bytes:
    return (priority & 0xFFFF).to_bytes(2, "big") + bytes.fromhex(base_mac.replace(":", ""))


def _stp_port_id(bridge_port: int, priority: int = STP_PORT_PRIORITY) -> bytes:
    return (((priority & 0xF0) << 8) | (bridge_port & 0x0FFF)).to_bytes(2, "big")


ENTITY = oid("1.3.6.1.2.1.47")
PAE = oid("1.0.8802.1.1.1.1")
PAE_SESSION_TIME = PAE + (2, 4, 1, 7)
LLDP = oid("1.0.8802.1.1.2")
LLDP_DOT1 = LLDP + (1, 5, 32962)
LLDP_DOT3 = LLDP + (1, 5, 4623)
LLDP_PORT_ADMIN = {"txOnly": 1, "rxOnly": 2, "txAndRx": 3, "disabled": 4}


def octets(value):
    return a.OctetString(value.encode("utf-8") if isinstance(value, str) else value)


def entity_inventory(cfg):
    """Return the live emulated inventory used by projection and change detection."""
    records = [(1, cfg.switch, cfg.switch.description, 0, 3, -1, None)]
    records.extend((p.bridge_port + 1, p, "Emulated Ethernet port", 1, 10, p.bridge_port, p.if_index)
                   for p in sorted(cfg.ports.values(), key=lambda p: p.bridge_port))
    rows = []
    for index, record, description, parent, kind, position, if_index in records:
        try:
            identity = uuid.UUID(record.id)
            identifier, uri = identity.bytes, identity.urn
        except ValueError:
            identifier, uri = b"", ""
        columns = {2: description, 3: (0, 0), 4: parent, 5: kind, 6: position, 7: record.name,
                   **{column: "" for column in range(8, 16)}, 16: 2, 17: bytes(8), 18: uri, 19: identifier}
        rows.append((index, columns, if_index))
    return tuple(rows)


def port_list(state, predicate):
    data = bytearray((max((p.bridge_port for p in state.cfg.ports.values()), default=0) + 7) // 8)
    for p in state.cfg.ports.values():
        if predicate(p):
            data[(p.bridge_port-1)//8] |= 0x80 >> ((p.bridge_port-1) % 8)
    return bytes(data)


def current_vlan_ports(state, vid):
    return {p.id for p in state.cfg.ports.values() if vid in p.admitted} | {
        session.port_id for session in state.radius_sessions.values() if state.session_vid(session) == vid}


class _SharedProjection:
    __slots__ = ("includes", "values", "materialized", "bases", "tables", "table_keys",
                 "scalar_keys", "families", "overlaps_cache", "entity_cache",
                 "active_pae_session_starts", "current0")

    def __init__(self, includes):
        self.includes = includes
        self.values = {}
        self.materialized = {}
        self.bases = set()
        self.tables = {}
        self.table_keys = {}
        self.scalar_keys = []
        self.families = []
        self.overlaps_cache = {}
        self.entity_cache = None
        self.active_pae_session_starts = {}
        self.current0 = None


def _port_bitmap_size(ports):
    return (max((p.bridge_port for p in ports.values()), default=0) + 7) // 8


def _ports_to_bitmap(size, bridge_ports):
    data = bytearray(size)
    for bp in bridge_ports:
        data[(bp - 1) // 8] |= 0x80 >> ((bp - 1) % 8)
    return bytes(data)


class Projection:
    def __init__(self, state, includes, *, _shared=None):
        self.state = state  # Published states are never subsequently changed by the engine.
        self.filtered = {}
        self._filtered_keys = {}
        self._uptime_materialized = None
        self._stp_change_materialized = None
        self._pae_time_materialized = None
        elapsed = int((time.monotonic() - state.boot_start) * 100)
        self.ticks = elapsed % 2**32
        self.wrapped = elapsed // 2**32 != state.uptime_epoch
        if _shared is None:
            parsed = tuple(oid(p) for p in includes)
            shared = _SharedProjection(parsed)
            self._shared = shared
            self.includes = shared.includes
            self._values = shared.values
            self.materialized = shared.materialized
            self.bases = shared.bases
            self._tables = shared.tables
            self._table_keys = shared.table_keys
            self.build()
            shared.scalar_keys = sorted(self._values)
            shared.families = sorted((*self._tables, CURRENT))
            self._scalar_keys = shared.scalar_keys
            self._families = shared.families
        else:
            self._shared = _shared
            self.includes = _shared.includes
            self._values = _shared.values
            self.materialized = _shared.materialized
            self.bases = _shared.bases
            self._tables = _shared.tables
            self._table_keys = _shared.table_keys
            self._scalar_keys = _shared.scalar_keys
            self._families = _shared.families

    def _stp_time_since_change(self):
        stp = getattr(self.state, "stp_state", None) or {}
        if not stp.get("top_changes"):
            return 0
        return (self.ticks - int(stp.get("last_topology_change", 0))) % 2**32

    @property
    def values(self):
        # Full ordinary enumeration is an inspection path, not a read-PDU cost.
        for prefix in self._tables:
            self.load_table(prefix)
        overrides = {}
        if SYS_UPTIME in self._values:
            overrides[SYS_UPTIME] = (a.TimeTicks, self.ticks)
        if STP_TIME_SINCE_CHANGE in self._values:
            overrides[STP_TIME_SINCE_CHANGE] = (a.TimeTicks, self._stp_time_since_change())
        for oid_name, started_ms in self._shared.active_pae_session_starts.items():
            if oid_name in self._values:
                overrides[oid_name] = (a.TimeTicks, ((self.state.sim_ms - started_ms) // 10) % 2**32)
        if overrides:
            return {**self._values, **overrides}
        return self._values

    @property
    def keys(self):
        return sorted(self.values)

    def allowed(self, name):
        return any(name[:len(p)] == p for p in self.includes)

    def overlaps(self, prefix):
        cache = self._shared.overlaps_cache
        hit = cache.get(prefix)
        if hit is None:
            hit = any(prefix[:len(p)] == p or p[:len(prefix)] == prefix for p in self.includes)
            cache[prefix] = hit
        return hit

    def put(self, base, suffix, value):
        base = oid(base)
        self.bases.add(base)
        full = base + tuple(suffix)
        if self.allowed(full):
            self._values[full] = value

    def table(self, prefix, columns, rows):
        prefix = oid(prefix)
        bases = {col: prefix + (col,) for col in columns}
        self.bases.update(bases.values())
        self._tables[prefix] = (bases, rows)

    def load_table(self, prefix):
        if prefix not in self._table_keys:
            bases, rows = self._tables[prefix]
            keys = []
            if self.overlaps(prefix):
                for index, values in rows():
                    for column, value in values.items():
                        name = bases[column] + tuple(index)
                        if self.allowed(name):
                            self._values[name] = value
                            keys.append(name)
            self._table_keys[prefix] = sorted(keys)
        return self._table_keys[prefix]

    def materialize(self, name):
        if name == SYS_UPTIME:
            if self._uptime_materialized is None:
                self._uptime_materialized = a.TimeTicks(self.ticks)
            return self._uptime_materialized
        if name == STP_TIME_SINCE_CHANGE:
            if self._stp_change_materialized is None:
                self._stp_change_materialized = a.TimeTicks(self._stp_time_since_change())
            return self._stp_change_materialized
        active_starts = self._shared.active_pae_session_starts
        if active_starts and name in active_starts:
            if self._pae_time_materialized is None:
                self._pae_time_materialized = {}
            cached = self._pae_time_materialized.get(name)
            if cached is None:
                cached = a.TimeTicks(((self.state.sim_ms - active_starts[name]) // 10) % 2**32)
                self._pae_time_materialized[name] = cached
            return cached
        if name not in self.materialized:
            syntax, value = self._values[name]
            self.materialized[name] = syntax(value)
        return self.materialized[name]

    def build(self):
        # Builders use only this immutable published Runtime and this PDU's time.
        s = self.state
        I = lambda value, syntax=a.Integer32: (syntax, value)
        O = lambda value, syntax=octets: (syntax, value)
        C = lambda value, syntax=a.Counter32: (syntax, value)
        G = lambda value, syntax=a.Gauge32: (syntax, value)
        T = lambda value, syntax=a.TimeTicks: (syntax, value)
        H = lambda value, syntax=a.Counter64: (syntax, value)
        D = lambda value, syntax=a.ObjectIdentifier: (syntax, value)
        P = lambda value, syntax=a.IpAddress: (syntax, value)
        sw = s.cfg.switch
        system = [O(sw.identity.sys_descr), D(sw.identity.sys_object_id) if sw.identity.sys_object_id else None,
                  T(None), O(sw.contact), O(sw.name), O(sw.location), I(2)]
        for n, value in enumerate(system, 1):
            if value is not None:
                self.put(f"1.3.6.1.2.1.1.{n}", (0,), value)
        self.put("1.3.6.1.2.1.2.1", (0,), I(len(s.cfg.ports)))

        def interfaces():
            rows = []
            peers = getattr(s, "link_peers", None) or {}
            for pid, p in s.cfg.ports.items():
                c, up = s.counters[pid], s.up(pid)
                peer = peers.get(pid)
                eff_speed = peer["speed_mbps"] * 1_000_000 if peer is not None else p.speed
                physical = port_mac_bytes(sw.base_mac, p.bridge_port)
                rows.append(((p.if_index,), {1: I(p.if_index), 2: O(p.name), 3: I(6), 4: I(p.mtu),
                    5: G(min(eff_speed, 2**32-1) if up else 0), 6: O(physical), 7: I(1 if p.admin_up else 2), 8: I(1 if up else 2),
                    9: T(c["last_change"]), 10: C(c["in_octets"] % 2**32), 11: C(c["in_ucast"] % 2**32),
                    13: C(c["in_discards"] % 2**32), 14: C(0),
                    16: C(c.get("out_octets", 0) % 2**32), 17: C(c.get("out_ucast", 0) % 2**32),
                    19: C(0), 20: C(0)}))
            return rows
        self.table("1.3.6.1.2.1.2.2.1", [1,2,3,4,5,6,7,8,9,10,11,13,14,16,17,19,20], interfaces)

        def extended():
            peers = getattr(s, "link_peers", None) or {}
            rows = []
            for pid, p in s.cfg.ports.items():
                c, up = s.counters[pid], s.up(pid)
                peer = peers.get(pid)
                eff_high = peer["speed_mbps"] if peer is not None else p.speed // 1_000_000
                rows.append(((p.if_index,), {1: O(p.name), 6: H(c["in_octets"] % 2**64),
                    7: H(c["in_ucast"] % 2**64), 10: H(c.get("out_octets", 0) % 2**64),
                    11: H(c.get("out_ucast", 0) % 2**64),
                    14: I(1 if p.link_notifications else 2), 15: G(eff_high if up else 0),
                    17: I(1), 18: O(p.alias), 19: T(c["discontinuity"])}))
            return rows
        self.table("1.3.6.1.2.1.31.1.1.1", [1,6,7,10,11,14,15,17,18,19], extended)

        def ip_addr_rows():
            rows = []
            seen_ips = set()
            all_ports = sorted(s.cfg.ports.values(), key=lambda p: p.if_index)
            for iface in switch_l3_interfaces(s.cfg):
                ip_str = iface["ip_address"]
                if ip_str in seen_ips:
                    continue
                seen_ips.add(ip_str)
                try:
                    ip_bytes = ipaddress.IPv4Address(ip_str).packed
                except ValueError:
                    continue
                vid = iface["vid"]
                matching = [p.if_index for p in all_ports if vid in p.admitted and vid not in p.forbidden]
                if_idx = matching[0] if matching else (all_ports[0].if_index if all_ports else 1)
                rows.append((tuple(ip_bytes), {
                    1: P(ip_str),
                    2: I(if_idx),
                    3: P("255.255.255.0"),
                    4: I(1),
                }))
            return rows
        self.table("1.3.6.1.2.1.4.20.1", [1, 2, 3, 4], ip_addr_rows)

        def effective_arp_entries():
            entries = {}
            for row in getattr(s, "arp", {}).values():
                if row["expires_at_ms"] <= s.sim_ms:
                    continue
                port = s.cfg.ports.get(row["port_id"])
                if port is None or row["vid"] not in s.cfg.vlans:
                    continue
                key = (port.if_index, row["ip_address"])
                prev = entries.get(key)
                if prev is None or row["last_seen_ms"] >= prev["last_seen_ms"]:
                    entries[key] = {
                        "if_index": port.if_index,
                        "ip_address": row["ip_address"],
                        "mac": row["mac"],
                        "type": 3,  # dynamic(3)
                        "last_seen_ms": row["last_seen_ms"],
                    }
            for entry in getattr(s.cfg, "static_arp", {}).values():
                port = s.cfg.ports.get(entry.port_id)
                if port is None or entry.vid not in s.cfg.vlans:
                    continue
                entries[(port.if_index, entry.ip_address)] = {
                    "if_index": port.if_index,
                    "ip_address": entry.ip_address,
                    "mac": entry.mac,
                    "type": 4,  # static(4)
                    "last_seen_ms": None,
                }
            return entries

        def ip_net_to_media_rows():
            rows = []
            for item in effective_arp_entries().values():
                try:
                    ip_bytes = ipaddress.IPv4Address(item["ip_address"]).packed
                except ValueError:
                    continue
                mac_bytes = bytes.fromhex(item["mac"].replace(":", ""))
                rows.append(((item["if_index"], *ip_bytes), {
                    1: I(item["if_index"]),
                    2: O(mac_bytes),
                    3: P(item["ip_address"]),
                    4: I(item["type"]),
                }))
            return rows
        self.table("1.3.6.1.2.1.4.22.1", [1, 2, 3, 4], ip_net_to_media_rows)

        def ip_net_to_physical_rows():
            rows = []
            for item in effective_arp_entries().values():
                try:
                    ip_bytes = ipaddress.IPv4Address(item["ip_address"]).packed
                except ValueError:
                    continue
                mac_bytes = bytes.fromhex(item["mac"].replace(":", ""))
                if item["last_seen_ms"] is None:
                    last_updated = 0
                else:
                    age_cs = max(0, (s.sim_ms - item["last_seen_ms"]) // 10)
                    last_updated = max(0, self.ticks - age_cs) % 2**32
                rows.append(((item["if_index"], 1, 4, *ip_bytes), {
                    4: O(mac_bytes),
                    5: T(last_updated),
                    6: I(item["type"]),
                    7: I(1),  # reachable(1)
                    8: I(1),  # active(1)
                }))
            return rows
        self.table("1.3.6.1.2.1.4.35.1", [4, 5, 6, 7, 8], ip_net_to_physical_rows)

        self.table("1.3.6.1.2.1.17.1.4.1", [1,2], lambda: [
            ((p.bridge_port,), {1:I(p.bridge_port), 2:I(p.if_index)}) for p in s.cfg.ports.values()])
        stp = getattr(s, "stp_state", None) or {}
        stp_root_mac = stp.get("designated_root_mac") or sw.base_mac
        stp_root_id = _bridge_id(stp_root_mac)
        stp_local_id = _bridge_id(sw.base_mac)
        stp_root_cost = int(stp.get("root_cost", 0))
        stp_root_port = int(stp.get("root_port", 0))
        stp_top_changes = int(stp.get("top_changes", 0))
        for base, val in {
            "17.2.1": I(3),  # ieee8021d(3)
            "17.2.2": I(STP_DEFAULT_PRIORITY),
            "17.2.3": T(None),
            "17.2.4": C(stp_top_changes % 2**32),
            "17.2.5": O(stp_root_id),
            "17.2.6": I(stp_root_cost),
            "17.2.7": I(stp_root_port),
        }.items():
            self.put("1.3.6.1.2.1." + base, (0,), val)

        def stp_ports():
            peers = getattr(s, "link_peers", None) or {}
            rows = []
            for pid, p in s.cfg.ports.items():
                up = s.up(pid)
                peer = peers.get(pid)
                if not up:
                    port_state = 1  # disabled(1)
                elif peer is not None and peer.get("stp_state") == "blocking":
                    port_state = 2  # blocking(2)
                else:
                    port_state = 5  # forwarding(5)
                if peer is not None and "stp_path_cost" in peer:
                    path_cost = int(peer["stp_path_cost"])
                    desig_cost = int(peer.get("stp_designated_cost", stp_root_cost))
                    desig_bridge = _bridge_id(peer.get("stp_designated_bridge_mac") or sw.base_mac)
                    desig_port = _stp_port_id(int(peer.get("stp_designated_port", p.bridge_port)))
                else:
                    speed_mbps = peer["speed_mbps"] if peer is not None else max(1, p.speed // 1_000_000)
                    path_cost = max(1, 20_000_000 // max(1, speed_mbps))
                    desig_cost = stp_root_cost
                    desig_bridge = stp_local_id
                    desig_port = _stp_port_id(p.bridge_port)
                rows.append(((p.bridge_port,), {
                    1: I(p.bridge_port),
                    2: I(STP_PORT_PRIORITY),
                    3: I(port_state),
                    4: I(1 if p.admin_up else 2),
                    5: I(path_cost),
                    6: O(stp_root_id),
                    7: I(desig_cost),
                    8: O(desig_bridge),
                    9: O(desig_port),
                }))
            return rows
        self.table("1.3.6.1.2.1.17.2.15.1", [1,2,3,4,5,6,7,8,9], stp_ports)
        self.table("1.3.6.1.2.1.17.7.1.4.5.1", [1,2,3,4], lambda: [
            ((p.bridge_port,), {1:G(p.pvid), 2:I(1), 3:I(1), 4:I(2)}) for p in s.cfg.ports.values()])
        for base, val in {
            "17.1.1": O(bytes.fromhex(sw.base_mac.replace(":", ""))), "17.1.2": I(len(s.cfg.ports)), "17.1.3": I(2),
            "17.4.1": C(s.learned_discards % 2**32), "17.4.2": I(sw.aging_seconds),
            "17.7.1.1.1": I(1), "17.7.1.1.2": I(4094), "17.7.1.1.3": G(4094),
            "17.7.1.1.4": G(len(s.cfg.vlans)), "17.7.1.1.5": I(2), "17.7.1.4.1": C(s.vlan_deletes % 2**32),
        }.items():
            self.put("1.3.6.1.2.1."+base, (0,), val)

        def legacy_fdb():
            rows = []
            for (_, address), r in s.fdb.items():
                if r["vid"] == sw.legacy_vlan:
                    index = tuple(bytes.fromhex(address.replace(":", "")))
                    rows.append((index, {1:O(bytes(index)), 2:I(r["bridge_port"]), 3:I(3)}))
            return rows
        self.table("1.3.6.1.2.1.17.4.3.1", [1,2,3], legacy_fdb)
        self.table("1.3.6.1.2.1.17.7.1.2.2.1", [2,3], lambda: [
            ((fid,)+tuple(bytes.fromhex(address.replace(":", ""))), {2:I(r["bridge_port"]), 3:I(3)})
            for (fid,address),r in s.fdb.items()])

        def fdb_counts():
            counts = Counter(r["fdb_id"] for r in s.fdb.values())
            return [((v.fdb_id,), {2: C(counts[v.fdb_id])}) for v in s.cfg.vlans.values()]
        self.table("1.3.6.1.2.1.17.7.1.2.1.1", [2], fdb_counts)

        def static_vlans():
            size = _port_bitmap_size(s.cfg.ports)
            admitted, forbidden, untagged = {}, {}, {}
            for p in s.cfg.ports.values():
                bp = p.bridge_port
                for vid in p.admitted:
                    admitted.setdefault(vid, []).append(bp)
                for vid in p.forbidden:
                    forbidden.setdefault(vid, []).append(bp)
                for vid in p.untagged:
                    untagged.setdefault(vid, []).append(bp)
            empty = bytes(size)
            return [((vid,), {1: O(v.name),
                2: O(_ports_to_bitmap(size, admitted[vid]) if vid in admitted else empty),
                3: O(_ports_to_bitmap(size, forbidden[vid]) if vid in forbidden else empty),
                4: O(_ports_to_bitmap(size, untagged[vid]) if vid in untagged else empty), 5: I(1)})
                for vid, v in s.cfg.vlans.items()]
        self.table("1.3.6.1.2.1.17.7.1.4.3.1", [1,2,3,4,5], static_vlans)
        self.bases.update(CURRENT+(i,) for i in range(3,8))

        def cached_inventory():
            if self._shared.entity_cache is None:
                self._shared.entity_cache = entity_inventory(s.cfg)
            return self._shared.entity_cache

        def physical_inventory():
            return [((index,), {column: (D if column == 3 else I if column in (4,5,6,16) else O)(value)
                for column,value in columns.items()}) for index,columns,_ in cached_inventory()]
        self.table(ENTITY+(1,1,1,1), range(2,20), physical_inventory)
        self.table(ENTITY+(1,3,2,1), (2,), lambda: [
            ((index,0), {2:D(oid("1.3.6.1.2.1.2.2.1.1")+(if_index,))})
            for index,_,if_index in cached_inventory() if if_index is not None])
        self.table(ENTITY+(1,3,3,1), (1,), lambda: [
            ((1,index), {1:I(index)}) for index,_,if_index in cached_inventory() if if_index is not None])
        self.put(ENTITY+(1,4,1), (0,), T(s.entity_last_change))
        self.put(PAE+(1,1), (0,), I(1))
        pae_cache = None
        def pae_rows():
            nonlocal pae_cache
            if pae_cache is not None:
                return pae_cache
            active_by_port = {}
            for session in s.radius_sessions.values():
                active_by_port.setdefault(session.port_id, session)
            pae_ports, configuration, statistics, diagnostics, sessions = [], [], [], [], []
            for pid, port in s.cfg.ports.items():
                index = (port.if_index,)
                facts = s.pae.get(pid)
                port_values = {3: O(b"\x80"), 4: I(2), 5: I(2)}
                if facts and facts["version"] is not None:port_values[2] = G(facts["version"])
                pae_ports.append((index, port_values))
                control = port.authentication.control
                multiple = control == "auto" and port.authentication.host_mode == "multi-auth"
                cfg_values = {3:I(1),4:I(1),6:I({"force-unauthorized":1,"auto":2,"force-authorized":3}[control]),14:I(2)}
                active = active_by_port.get(pid)
                if not multiple:
                    if control != "auto":
                        cfg_values.update({1:I(8 if control=="force-authorized" else 9),2:I(6),5:I(1 if control=="force-authorized" else 2)})
                    else:
                        cfg_values[5] = I(1 if active else 2)
                        if not s.up(pid):cfg_values.update({1:I(2),2:I(6)})
                        elif facts:
                            if facts["state"] is not None:cfg_values[1]=I(facts["state"])
                            if facts["backend"] is not None:cfg_values[2]=I(facts["backend"])
                        elif port.authentication.method=="mab":cfg_values.update({1:I(2),2:I(6)})
                    if active and active.policy.session_timeout is not None:
                        enabled = active.policy.termination_action == 1
                        period = active.policy.session_timeout if enabled else 0
                    else:
                        period = s.cfg.radius.reauthentication_seconds
                        enabled = period > 0
                    cfg_values.update({12:G(period),13:I(1 if enabled else 2)})
                    last = s.last_auth_sessions.get(pid)
                    if active:
                        oid_name = PAE_SESSION_TIME + index
                        if self.allowed(oid_name):
                            self._shared.active_pae_session_starts[oid_name] = active.started_ms
                        row = {1: H(active.in_octets % 2**64), 3: C(active.in_packets % 2**32),
                               5: O(active.id), 6: I(1), 7: T(None), 8: I(999)}
                        sessions.append((index, row))
                    elif last:
                        row = {1: H(last["in_octets"] % 2**64), 3: C(last["in_packets"] % 2**32),
                               5: O(last["id"]), 6: I(1),
                               7: T(((last["ended_ms"] - last["started_ms"]) // 10) % 2**32)}
                        if last["cause"] is not None:
                            row[8] = I(last["cause"])
                        sessions.append((index, row))
                configuration.append((index,cfg_values))
                if facts is None or facts["precise"]:
                    counters = facts["counters"] if facts else [0]*8
                    stat = {col:C(value % 2**32) for col,value in enumerate(counters,1)}
                    diag = facts["diagnostics"] if facts else [0]*4
                    diagnostics.append((index,{col:C(value % 2**32) for col,value in enumerate(diag,3)}))
                else:stat={}
                if facts and facts["precise"] and facts["last_version"] is not None:
                    stat.update({11:G(facts["last_version"]),12:O(facts["last_source"])})
                statistics.append((index,stat))
            pae_cache = (pae_ports, configuration, statistics, diagnostics, sessions)
            return pae_cache
        self.table(PAE+(1,2,1), (2,3,4,5), lambda: pae_rows()[0])
        self.table(PAE+(2,1,1), (1,2,3,4,5,6,12,13,14), lambda: pae_rows()[1])
        self.table(PAE+(2,2,1), (1,2,3,4,5,6,7,8,11,12), lambda: pae_rows()[2])
        self.table(PAE+(2,3,1), (3,4,5,6), lambda: pae_rows()[3])
        self.table(PAE+(2,4,1), (1,3,5,6,7,8), lambda: pae_rows()[4])

        # LLDP-MIB (IEEE 802.1AB-2005, 1.0.8802.1.1.2)
        lldp_stats = getattr(s, "lldp_stats", None) or {"last_change": 0, "inserts": 0, "deletes": 0, "drops": 0, "ageouts": 0}
        self.table(LLDP + (1, 1, 6, 1), (2, 3, 4), lambda: [
            ((p.bridge_port,), {
                2: I(LLDP_PORT_ADMIN[p.lldp_mode] if sw.lldp_enabled else 4),
                3: I(1 if p.lldp_notification_enable else 2),
                4: O(lldp_basic_tlv_bits(p.lldp_tx_tlvs)),
            })
            for p in s.cfg.ports.values()
        ])

        def lldp_cfg_man_addr():
            ip = effective_management_ip(s.cfg)
            if not ip:
                return []
            octs = tuple(ipaddress.IPv4Address(ip).packed)
            return [((1, 4) + octs, {1: O(port_list(s, lambda p: p.lldp_tx_tlvs.mgmt_addr))})]
        self.table(LLDP + (1, 1, 7, 1), (1,), lldp_cfg_man_addr)

        self.put(LLDP + (1, 2, 1), (0,), T(lldp_stats["last_change"] % 2**32))
        self.put(LLDP + (1, 2, 2), (0,), G(lldp_stats["inserts"] % 2**32))
        self.put(LLDP + (1, 2, 3), (0,), G(lldp_stats["deletes"] % 2**32))
        self.put(LLDP + (1, 2, 4), (0,), G(lldp_stats["drops"] % 2**32))
        self.put(LLDP + (1, 2, 5), (0,), G(lldp_stats["ageouts"] % 2**32))

        self.put(LLDP + (1, 3, 1), (0,), I(4))  # macAddress(4)
        self.put(LLDP + (1, 3, 2), (0,), O(bytes.fromhex(sw.base_mac.replace(":", ""))))
        self.put(LLDP + (1, 3, 3), (0,), O(sw.name))
        self.put(LLDP + (1, 3, 4), (0,), O(sw.identity.sys_descr))
        self.put(LLDP + (1, 3, 5), (0,), O(b"\x20"))  # bridge(2)
        self.put(LLDP + (1, 3, 6), (0,), O(b"\x20"))  # bridge(2)

        def lldp_loc_port_rows():
            rows = []
            for p in s.cfg.ports.values():
                subtype_code, port_id_bytes, _ = resolve_lldp_port_id(s.cfg, p)
                rows.append(((p.bridge_port,), {
                    2: I(subtype_code),
                    3: O(port_id_bytes),
                    4: O(resolve_lldp_port_desc(p)),
                }))
            return rows
        self.table(LLDP + (1, 3, 7, 1), (2, 3, 4), lldp_loc_port_rows)

        def lldp_loc_man_addr():
            ip = effective_management_ip(s.cfg)
            if not ip:
                return []
            octs = tuple(ipaddress.IPv4Address(ip).packed)
            # Variable-length LldpManAddress index: subtype(1=ipV4), length(4), 4 IPv4 octets
            return [((1, 4) + octs, {3: I(5), 4: I(1), 5: I(0), 6: D((0, 0))})]
        self.table(LLDP + (1, 3, 8, 1), (3, 4, 5, 6), lldp_loc_man_addr)

        def lldp_rem_rows():
            peers = getattr(s, "link_peers", None)
            if not peers:
                return []
            rows = []
            for pid, peer in peers.items():
                neighbor = peer.get("lldp_neighbor")
                port = s.cfg.ports.get(pid)
                if neighbor is None or port is None:
                    continue
                index = (0, port.bridge_port, neighbor["rem_index"])
                port_id_wire = (
                    bytes.fromhex(neighbor["port_id_hex"])
                    if "port_id_hex" in neighbor
                    else neighbor["port_name"]
                )
                cap_sup = b"\x20" if neighbor.get("sys_cap_supported", ["bridge"]) else b"\x00"
                cap_en = b"\x20" if neighbor.get("sys_cap_enabled", ["bridge"]) else b"\x00"
                rows.append((index, {
                    4: I(4),
                    5: O(bytes.fromhex(neighbor["chassis_mac"].replace(":", ""))),
                    6: I(neighbor.get("port_id_subtype_code", 5)),
                    7: O(port_id_wire),
                    8: O(neighbor["port_desc"]),
                    9: O(neighbor["sys_name"]),
                    10: O(neighbor["sys_descr"]),
                    11: O(cap_sup),
                    12: O(cap_en),
                }))
            return rows
        self.table(LLDP + (1, 4, 1, 1), (4, 5, 6, 7, 8, 9, 10, 11, 12), lldp_rem_rows)

        def lldp_rem_man_addr():
            peers = getattr(s, "link_peers", None)
            if not peers:
                return []
            rows = []
            for pid, peer in peers.items():
                neighbor = peer.get("lldp_neighbor")
                port = s.cfg.ports.get(pid)
                if neighbor is None or port is None or not neighbor.get("management_ip"):
                    continue
                octs = tuple(ipaddress.IPv4Address(neighbor["management_ip"]).packed)
                index = (0, port.bridge_port, neighbor["rem_index"], 1, 4) + octs
                rows.append((index, {3: I(1), 4: I(0), 5: D((0, 0))}))
            return rows
        self.table(LLDP + (1, 4, 2, 1), (3, 4, 5), lldp_rem_man_addr)

        # LLDP-EXT-DOT1-MIB (IEEE 802.1AB-2005, 1.0.8802.1.1.2.1.5.32962)
        self.table(LLDP_DOT1 + (1, 1, 1, 1), (1,), lambda: [
            ((p.bridge_port,), {1: I(1 if p.lldp_tx_tlvs.port_vlan else 2)})
            for p in s.cfg.ports.values()
        ])

        def lldp_dot1_cfg_vlan_name():
            rows = []
            for p in s.cfg.ports.values():
                val = I(1 if p.lldp_tx_tlvs.vlan_name else 2)
                for vid in sorted(p.admitted):
                    if vid in s.cfg.vlans and vid not in p.forbidden:
                        rows.append(((p.bridge_port, vid), {1: val}))
            return rows
        self.table(LLDP_DOT1 + (1, 1, 2, 1), (1,), lldp_dot1_cfg_vlan_name)

        self.table(LLDP_DOT1 + (1, 2, 1, 1), (1,), lambda: [
            ((p.bridge_port,), {1: I(p.pvid)})
            for p in s.cfg.ports.values()
        ])

        def lldp_dot1_loc_vlan_name():
            rows = []
            for p in s.cfg.ports.values():
                for vid in sorted(p.admitted):
                    vlan = s.cfg.vlans.get(vid)
                    if vlan is not None and vid not in p.forbidden:
                        rows.append(((p.bridge_port, vid), {2: O(vlan.name or f"VLAN{vid:04d}")}))
            return rows
        self.table(LLDP_DOT1 + (1, 2, 3, 1), (2,), lldp_dot1_loc_vlan_name)

        def lldp_dot1_rem_port_vlan():
            peers = getattr(s, "link_peers", None)
            if not peers:
                return []
            rows = []
            for pid, peer in peers.items():
                neighbor = peer.get("lldp_neighbor")
                port = s.cfg.ports.get(pid)
                if neighbor is None or port is None or neighbor.get("port_vlan_id") is None:
                    continue
                rows.append(((0, port.bridge_port, neighbor["rem_index"]), {1: I(neighbor["port_vlan_id"])}))
            return rows
        self.table(LLDP_DOT1 + (1, 3, 1, 1), (1,), lldp_dot1_rem_port_vlan)

        def lldp_dot1_rem_vlan_name():
            peers = getattr(s, "link_peers", None)
            if not peers:
                return []
            rows = []
            for pid, peer in peers.items():
                neighbor = peer.get("lldp_neighbor")
                port = s.cfg.ports.get(pid)
                if neighbor is None or port is None:
                    continue
                for entry in neighbor.get("vlan_names") or ():
                    rows.append(((0, port.bridge_port, neighbor["rem_index"], entry["vid"]), {2: O(entry["name"])}))
            return rows
        self.table(LLDP_DOT1 + (1, 3, 3, 1), (2,), lldp_dot1_rem_vlan_name)

        # LLDP-EXT-DOT3-MIB (IEEE 802.1AB-2005, 1.0.8802.1.1.2.1.5.4623)
        self.table(LLDP_DOT3 + (1, 1, 1, 1), (1,), lambda: [
            ((p.bridge_port,), {1: O(lldp_dot3_tlv_bits(p.lldp_tx_tlvs))})
            for p in s.cfg.ports.values()
        ])
        self.table(LLDP_DOT3 + (1, 2, 4, 1), (1,), lambda: [
            ((p.bridge_port,), {1: I(min(p.mtu + 18, 65535))})
            for p in s.cfg.ports.values()
        ])

        def lldp_dot3_rem_max_frame():
            peers = getattr(s, "link_peers", None)
            if not peers:
                return []
            rows = []
            for pid, peer in peers.items():
                neighbor = peer.get("lldp_neighbor")
                port = s.cfg.ports.get(pid)
                if neighbor is None or port is None or neighbor.get("max_frame_size") is None:
                    continue
                rows.append(((0, port.bridge_port, neighbor["rem_index"]), {1: I(neighbor["max_frame_size"])}))
            return rows
        self.table(LLDP_DOT3 + (1, 3, 4, 1), (1,), lldp_dot3_rem_max_frame)

    def current(self, cutoff):
        if cutoff in self.filtered:
            return self.filtered[cutoff]
        if cutoff == 0:
            cached = self._shared.current0
            if cached is not None and cached[0] == self.wrapped:
                self.filtered[0] = cached[1]
                self._filtered_keys[0] = cached[2]
                return cached[1]
        values = {}
        if not self.overlaps(CURRENT):
            self.filtered[cutoff] = values
            self._filtered_keys[cutoff] = []
            return values
        s = self.state
        if cutoff and cutoff > self.ticks:
            self.filtered[cutoff] = values
            self._filtered_keys[cutoff] = []
            return values
        size = _port_bitmap_size(s.cfg.ports)
        admitted, untagged = {}, {}
        for p in s.cfg.ports.values():
            bp = p.bridge_port
            for vid in p.admitted:
                admitted.setdefault(vid, set()).add(bp)
            for vid in p.untagged:
                untagged.setdefault(vid, []).append(bp)
        for session in s.radius_sessions.values():
            p = s.cfg.ports.get(session.port_id)
            if p is not None:
                admitted.setdefault(s.session_vid(session), set()).add(p.bridge_port)
        empty = bytes(size)
        for vid, v in s.cfg.vlans.items():
            # Wrap resets conceptual row timestamps independently of USM time.
            created, changed = [0,0] if self.wrapped else s.vlan_times[vid]
            if cutoff and changed < cutoff:
                continue
            egress = _ports_to_bitmap(size, admitted[vid]) if vid in admitted else empty
            untag = _ports_to_bitmap(size, untagged[vid]) if vid in untagged else empty
            columns = {3: a.Gauge32(v.fdb_id), 4: a.OctetString(egress),
                       5: a.OctetString(untag), 6: a.Integer32(2), 7: a.TimeTicks(created)}
            for col, value in columns.items():
                name = CURRENT + (col, cutoff, vid)
                if self.allowed(name):
                    values[name] = value
        keys = sorted(values)
        self.filtered[cutoff] = values
        self._filtered_keys[cutoff] = keys
        if cutoff == 0:
            self._shared.current0 = (self.wrapped, values, keys)
        return values

    def cutoff(self, name):
        return name[len(CURRENT)+1] if name[:len(CURRENT)] == CURRENT and len(name) >= len(CURRENT)+2 else 0

    def get(self, name):
        name = oid(name)
        if not self.allowed(name):
            return name, exceptions.noSuchObject
        known = any(name[:len(base)] == base for base in self.bases)
        if not known:
            return name, exceptions.noSuchObject
        if name[:len(CURRENT)] == CURRENT:
            value = self.current(self.cutoff(name)).get(name)
        else:
            for prefix in self._tables:
                if name[:len(prefix)] == prefix:
                    self.load_table(prefix)
                    break
            value = self.materialize(name) if name in self._values else None
        return name, value if value is not None else exceptions.noSuchInstance

    def next(self, name):
        name = oid(name)
        index = bisect_right(self._scalar_keys, name)
        scalar = self._scalar_keys[index] if index < len(self._scalar_keys) else None
        for prefix in self._families:
            # Registered table intervals are disjoint. An unknown/hidden/empty
            # family cannot terminate a walk; continue to the global successor.
            if name >= prefix[:-1] + (prefix[-1]+1,) or not self.overlaps(prefix):
                continue
            if scalar is not None and scalar < prefix:
                return scalar, self.materialize(scalar)
            if prefix == CURRENT:
                cutoff = self.cutoff(name)
                values = self.current(cutoff)
                keys = self._filtered_keys[cutoff]
            else:
                keys = self.load_table(prefix)
            index = bisect_right(keys, name)
            if index < len(keys):
                candidate = keys[index]
                if scalar is not None and scalar < candidate:
                    return scalar, self.materialize(scalar)
                return candidate, values[candidate] if prefix == CURRENT else self.materialize(candidate)
        if scalar is not None:
            return scalar, self.materialize(scalar)
        return name, exceptions.endOfMibView


# Maximum access and this product's write subset are separate metadata. The
# descriptor keys are the exact column prefixes; indexes retain their MIB owner.
WRITE_OBJECTS = {
    oid("1.3.6.1.2.1.2.2.1.7"): ("admin", a.Integer32.tagSet),
    PAE+(1,2,1,4): ("pae-initialize", a.Integer32.tagSet),
    PAE+(1,2,1,5): ("pae-reauthenticate", a.Integer32.tagSet),
    PAE+(2,1,1,6): ("pae-control", a.Integer32.tagSet),
    oid("1.3.6.1.2.1.17.7.1.4.5.1.1"): ("pvid", a.Gauge32.tagSet),
    **{oid("1.3.6.1.2.1.17.7.1.4.3.1") + (column,): (kind, syntax.tagSet)
       for column, kind, syntax in ((1, "name", a.OctetString), (2, "egress", a.OctetString),
           (3, "forbidden", a.OctetString), (4, "untagged", a.OctetString), (5, "row", a.Integer32))},
}
BITMAP_FIELDS = {"egress": "admitted", "untagged": "untagged", "forbidden": "forbidden"}


class SetError(Exception):
    def __init__(self, status, index):
        self.status, self.index = status, index
        super().__init__(f"{status} at binding {index}")


@dataclass(frozen=True)
class Assignment:
    index: int
    kind: str
    key: int | str
    value: object


@dataclass(frozen=True)
class SetPlan:
    before: object
    candidate: object
    assignments: tuple
    creates: frozenset
    deletes: frozenset
    affected_ports: frozenset
    first_effective: int
    pae_actions: tuple = ()

    @property
    def changed(self):
        return self.candidate != self.before or bool(self.pae_actions)


def _write_object(name):
    return next(((base, kind, tag) for base, (kind, tag) in WRITE_OBJECTS.items()
                 if name[:len(base)] == base), None)


def _row_error(exists, vid, value):
    if value not in (1, 2, 4, 5, 6):
        return "wrongValue"
    if (exists and value in (4, 5)) or (not exists and value in (1, 2)):
        return "inconsistentValue"
    if value in (2, 5):
        return "wrongValue"
    if vid == 1 and value == 6:
        return "inconsistentValue"
    return None


def plan_set(cfg, bindings, includes):
    """Validate original positions and return one simultaneous configuration plan.

    Authentication and response-budget checks belong to the adapter. This pure
    function never changes the caller's configuration or derives runtime effects.
    """
    prefixes = tuple(oid(p) for p in includes)
    original = [(oid(name), value) for name, value in bindings]
    row_intent = {}
    # Look ahead only for row intent. Each occurrence still receives all ordinary
    # checks in its original position, including denied or malformed row commands.
    # The first occurrence supplies intent; a later duplicate cannot alter it.
    for name, value in original:
        descriptor = _write_object(name)
        if descriptor:
            base, kind, tag = descriptor
            if kind == "row" and len(name) == len(base) + 1:
                row_intent.setdefault(name[-1], int(value) if value.tagSet == tag else None)
    creates = {vid for vid, value in row_intent.items() if value == 4}
    destroys = {vid for vid, value in row_intent.items() if value == 6}
    ports_by_if = {p.if_index: p.id for p in cfg.ports.values()}
    ports_by_bridge = {p.bridge_port: p.id for p in cfg.ports.values()}
    assignments, seen = [], {}
    for index, (name, wire) in enumerate(original, 1):
        def fail(status):
            raise SetError(status, index)
        if not any(name[:len(p)] == p for p in prefixes):
            fail("noAccess")
        descriptor = _write_object(name)
        if descriptor is None:
            fail("notWritable")
        base, kind, tag = descriptor
        if wire.tagSet != tag:
            fail("wrongType")
        if kind in ("admin", "pvid", "row", "pae-control", "pae-initialize", "pae-reauthenticate"):
            value = int(wire)
            if ((kind == "admin" and value not in (1, 2)) or
                    (kind == "pvid" and not 1 <= value <= 4094) or
                    (kind == "row" and value not in (1, 2, 4, 5, 6)) or
                    (kind == "pae-control" and value not in (1,2,3)) or
                    (kind in ("pae-initialize","pae-reauthenticate") and value not in (1,2))):
                fail("wrongValue")
        elif kind == "name":
            raw = wire.asOctets()
            if len(raw) > 32:
                fail("wrongLength")
            try:
                value = raw.decode("utf-8")
            except UnicodeDecodeError:
                fail("wrongValue")
        else:
            members = set()
            for offset, octet in enumerate(wire.asOctets()):
                for bit in range(8):
                    if octet & (0x80 >> bit):
                        port = ports_by_bridge.get(offset * 8 + bit + 1)
                        if port is None:
                            fail("wrongValue")
                        members.add(port)
            value = frozenset(members)
        if len(name) != len(base) + 1:
            fail("noCreation")
        key = name[-1]
        if kind in ("admin", "pvid", "pae-control", "pae-initialize", "pae-reauthenticate"):
            key = (ports_by_bridge if kind == "pvid" else ports_by_if).get(key)
            if key is None:
                fail("noCreation")
        elif not 1 <= key <= 4094:
            fail("noCreation")
        if kind == "row":
            error = _row_error(key in cfg.vlans, key, value)
            if error:
                fail(error)
        elif kind not in ("admin", "pvid", "pae-control", "pae-initialize", "pae-reauthenticate"):
            if key not in cfg.vlans and key not in creates:
                fail("inconsistentName")
            if key in destroys:
                fail("inconsistentValue")
        prior = seen.get((kind, key))
        if prior is not None and prior.value != value:
            fail("inconsistentValue")
        assignment = Assignment(index, kind, key, value)
        assignments.append(assignment)
        seen.setdefault((kind, key), assignment)

    deletes = destroys & cfg.vlans.keys()
    candidate = cfg.model_copy(deep=True)
    for vid in deletes:
        del candidate.vlans[vid]
    for vid in creates:
        candidate.vlans[vid] = Vlan(vid=vid, fdb_id=1000 + vid)
    for pid, port in candidate.ports.items():
        old = cfg.ports[pid]
        for field in BITMAP_FIELDS.values():
            setattr(port, field, [v for v in getattr(old, field) if v not in deletes])
        if old.pvid in deletes and ("pvid", pid) not in seen:
            port.pvid = 1
            if 1 not in port.admitted:
                port.admitted.append(1)
            if old.pvid in old.untagged and 1 not in port.untagged:
                port.untagged.append(1)
    if candidate.switch.legacy_vlan in deletes:
        candidate.switch.legacy_vlan = 1
    effective = []
    pae_actions = {}
    for op in seen.values():
        kind, key, value = op.kind, op.key, op.value
        if kind == "admin":
            candidate.ports[key].admin_up = value == 1
            changed = (value == 1) != cfg.ports[key].admin_up
        elif kind == "pae-control":
            control = {1:"force-unauthorized",2:"auto",3:"force-authorized"}[value]
            candidate.ports[key].authentication.control = control
            changed = control != cfg.ports[key].authentication.control
        elif kind in ("pae-initialize", "pae-reauthenticate"):
            changed = value == 1
            if changed and (kind == "pae-initialize" or key not in pae_actions):
                pae_actions[key] = "initialize" if kind == "pae-initialize" else "reauthenticate"
        elif kind == "pvid":
            candidate.ports[key].pvid = value
            changed = value != cfg.ports[key].pvid
        elif kind == "name":
            candidate.vlans[key].name = value
            changed = key not in cfg.vlans or value != cfg.vlans[key].name
        elif kind == "row":
            changed = value == 4 or (value == 6 and key in cfg.vlans)
        else:
            field = BITMAP_FIELDS[kind]
            changed = value != {p.id for p in cfg.ports.values() if key in getattr(p, field)}
            for pid, port in candidate.ports.items():
                memberships = list(getattr(port, field))
                if pid in value and key not in memberships:
                    memberships.append(key)
                elif pid not in value and key in memberships:
                    memberships.remove(key)
                setattr(port, field, memberships)
        if changed:
            effective.append(op.index)

    # Per-varbind checks own types and row intent. From a valid prestate, only
    # changed ports (including deletion fallback) need final relationship checks.
    fields = ("admin_up", "pvid", "admitted", "untagged", "forbidden", "authentication")
    affected = frozenset(pid for pid, p in candidate.ports.items()
                         if any(getattr(p, f) != getattr(cfg.ports[pid], f) for f in fields))
    conflicts = set()
    for pid in affected:
        port = candidate.ports[pid]
        admitted = set(port.admitted)
        overlap = admitted & set(port.forbidden)
        missing_tags = set(port.untagged) - admitted
        missing_pvid = port.pvid not in admitted
        illegal = overlap | missing_tags | ({port.pvid} if missing_pvid else set())
        if not illegal:
            continue
        for op in assignments:
            if ((op.kind == "pvid" and op.key == pid and missing_pvid) or
                (op.kind == "egress" and (op.key in overlap | missing_tags or
                                         (op.key == port.pvid and missing_pvid))) or
                (op.kind == "forbidden" and op.key in overlap) or
                (op.kind == "untagged" and op.key in missing_tags) or
                (op.kind == "row" and op.value == 6 and op.key == cfg.ports[pid].pvid and
                 op.key in deletes and ("pvid", pid) not in seen and 1 in illegal)):
                conflicts.add(op.index)
    if conflicts:
        raise SetError("inconsistentValue", min(conflicts))
    # Existing custom FDB identifiers stay stable. A colliding new static row
    # cannot be allocated in this fixed independent-FDB profile.
    for op in assignments:
        if op.kind == "row" and op.value == 4 and any(
                v.vid != op.key and v.fdb_id == candidate.vlans[op.key].fdb_id for v in candidate.vlans.values()):
            raise SetError("resourceUnavailable", op.index)
    return SetPlan(cfg, candidate, tuple(assignments), frozenset(creates), frozenset(deletes),
                   affected, min(effective, default=0), tuple(sorted(pae_actions.items())))
