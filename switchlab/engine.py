from __future__ import annotations

import asyncio
import copy
import hashlib
import heapq
import json
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace

from .mib import entity_inventory, plan_set, current_vlan_ports
from .storage import split_configuration, compose_configuration, reconciled_startup
from .radius import RadiusError, resolve_nas_identity
from .models import CertificateAuthority, Configuration, Credential, CredentialAuth, Community, UsmUser, AccessGroup, PollingAccess, WritingAccess, incoming_policy, Endpoint, Port, SnmpSettings, StaticArpEntry, Target, View, Vlan, RadiusMaterial, SupplicantTemplate, RadiusSettings, allocate_lab_ip, configuration_error, switch_l3_interfaces, uid
from .common import CommandError, event_resource_label, require
from .access_commands import ACCESS_ACTIONS, apply_access
from .access_state import AccessSession, AccessState  # AccessSession is re-exported for callers
from .dynamic_authorization import DynamicAuthorization
from .radius_workers import Accounting, Authentication




def merge_policy(saved, fields):
    fields = dict(fields)
    for use in ("polling", "writing"):
        if use in saved and isinstance(fields.get(use), dict):
            fields[use] = {**saved[use], **fields[use]}
    return {**saved, **fields}


def merge_credential(cfg, previous, fields):
    saved = previous.model_dump() if previous else {}
    fields = dict(fields)
    version = fields.get("version", previous.version if previous else "2c")
    converting = previous is not None and version != previous.version
    transfer_present = "access_transfer" in fields
    transfer = fields.pop("access_transfer", None)
    group_present = "group_id" in fields
    if converting:
        require(not {"polling", "writing"} & fields.keys(),
                "Protocol conversion cannot include read/write overrides", 422)
        if version == "3":
            require(fields.get("security_level") in ("noAuthNoPriv", "authNoPriv", "authPriv"),
                    "Select an explicit protection profile for protocol conversion", 422)
            require(transfer_present != group_present,
                    "Choose keep, none, or an existing group for protocol conversion", 422)
        else:
            require(transfer_present and not group_present,
                    "Choose keep or none for protocol conversion", 422)
        if transfer_present:
            require(transfer in ("keep", "none"), "Invalid access transfer", 422)
        policy = incoming_policy(cfg, previous)
        kept = ({use: getattr(policy, use).model_dump() for use in ("polling", "writing")}
                if policy else {"polling": PollingAccess().model_dump(), "writing": WritingAccess().model_dump()})
        for name in ("polling", "writing", "group_id"):
            saved.pop(name, None)
        if version == "3":
            if transfer == "keep":
                group = AccessGroup(label=fields.get("label", previous.label),
                    minimum_security_level=fields.get("security_level", "authPriv"), **kept)
                cfg.groups[group.id] = group
                cfg.check_snmp_limit("groups")
                cfg.check_policy(group)
                fields["group_id"] = group.id
            elif transfer == "none":
                fields["group_id"] = None
        elif transfer == "keep":
            fields.update(kept)
    else:
        require(not transfer_present, "Access transfer is only valid for protocol conversion", 422)
    if version == "3":
        require(not {"polling", "writing"} & fields.keys(),
                "SNMPv3 incoming access belongs to the selected group", 422)
    else:
        require(not group_present, "SNMPv2c communities cannot select a group", 422)
    if previous is None or converting:
        for key in ("community", "username", "security_level", "auth_protocol", "priv_protocol", "auth_key", "priv_key"):
            saved.pop(key, None)
        if version == "2c":
            fields.update(username="", security_level="noAuthNoPriv", auth_key=None, priv_key=None)
        else:
            fields["community"] = None
    else:
        for key in ("community", "auth_key", "priv_key"):
            if fields.get(key) == "":
                fields.pop(key)
    cls = Community if version == "2c" else UsmUser
    return cls.model_validate(merge_policy(saved, fields))



@dataclass(frozen=True)
class Job:
    endpoint_id: str
    source_id: str
    port_id: str
    epoch: str
    endpoint_generation: str
    port_generation: str
    mac: str
    vid: int
    due: int


@dataclass
class Runtime(AccessState):
    cfg: Configuration
    revision: int = 0
    configuration_revision: int = 0
    startup: dict = field(default_factory=dict, repr=False)
    startup_revision: int = 0
    configuration_dirty: bool = False
    configuration_incarnation: str = field(default_factory=uid, repr=False)
    sim_ms: int = 0
    epoch: str = field(default_factory=uid)
    boot_start: float = field(default_factory=time.monotonic)
    uptime_epoch: int = 0
    entity_last_change: int = 0
    egens: dict = field(default_factory=dict)
    pgens: dict = field(default_factory=dict)
    credential_generations: dict = field(default_factory=dict)
    activation: str = field(default_factory=uid)
    jobs: dict = field(default_factory=dict)
    fdb: dict = field(default_factory=dict)
    counters: dict = field(default_factory=dict)
    vlan_times: dict = field(default_factory=dict)
    events: list = field(default_factory=list)
    outbox: list = field(default_factory=list)
    event_id: int = 0
    learned_discards: int = 0
    vlan_deletes: int = 0
    notification_drops: int = 0
    radius_attempts: dict = field(default_factory=dict)
    radius_sessions: dict = field(default_factory=dict)
    radius_status: dict = field(default_factory=dict)
    advance_operation: dict | None = None
    renewal_budget_time: int = 0
    renewal_budget: dict = field(default_factory=dict)
    accounting_outbox: list = field(default_factory=list, repr=False)
    accounting_sequence: int = 0
    accounting_drops: dict = field(default_factory=dict)
    pae: dict = field(default_factory=dict)
    last_auth_sessions: dict = field(default_factory=dict, repr=False)
    link_peers: dict = field(default_factory=dict)
    lldp_stats: dict = field(default_factory=lambda: {"last_change": 0, "inserts": 0, "deletes": 0, "drops": 0, "ageouts": 0})
    lldp_next_rem_index: dict = field(default_factory=dict, repr=False)
    stp_state: dict = field(default_factory=dict)
    arp: dict = field(default_factory=dict)
    comm_status: dict = field(default_factory=dict)

    def uptime(self):
        if not self.cfg.switch.powered_on:
            return 0
        return int((time.monotonic() - self.boot_start) * 100) % 2**32

    def attached(self, port_id):
        return [eid for eid, pid in self.cfg.attachments.items() if pid == port_id]

    def carrier(self, port_id):
        if not self.cfg.switch.powered_on:
            return False
        link = self.link_peers.get(port_id)
        if link is not None:
            return bool(link["link_admin_up"] and link["peer_admin_up"] and not link["peer_forced_down"] and link["peer_switch_up"])
        p = self.cfg.ports[port_id]
        return p.shared_partner if p.mode == "shared" else bool(self.attached(port_id))

    def up(self, port_id):
        if not self.cfg.switch.powered_on:
            return False
        p = self.cfg.ports[port_id]
        return p.admin_up and not p.forced_down and self.carrier(port_id)

    def gate(self):
        return bool(self.cfg.switch.powered_on and self.cfg.switch.identity.sys_object_id and self.cfg.snmp.enabled)

    def event(self, kind, **details):
        # Capture public subject facts on this candidate, not on later display.
        # Explicit context (including old objects) always takes precedence.
        for id_field, index_field in (("port_id", "if_index"),
                ("before_port_id", "before_if_index"), ("after_port_id", "after_if_index")):
            port = self.cfg.ports.get(details.get(id_field))
            if port is not None:
                details.setdefault(index_field, port.if_index)
        endpoint = self.cfg.endpoints.get(details.get("endpoint_id"))
        if endpoint is not None:
            details.setdefault("endpoint_name", endpoint.name)
            source = next((source for source in endpoint.sources if source.id == details.get("source_id")), None)
            if source is not None:
                details.setdefault("source_mac", source.mac)
        self.event_id += 1
        # History owns its nested payloads; status and caller data can change.
        copied = {k: (copy.deepcopy(v) if isinstance(v, (dict, list, set)) else v) for k, v in details.items()}
        event = dict(id=self.event_id, kind=kind, simulation_ms=self.sim_ms, uptime=self.uptime(), revision=self.revision + 1, **copied)
        self.events.append(event)
        if len(self.events) > 2000:
            del self.events[:-2000]
        return event

    def configuration_events(self, before):
        """Record actual resource effects, never arbitrary configuration values."""
        public_port_fields = {"admin_up", "shared_partner", "forced_down", "pvid",
                              "admitted", "untagged", "forbidden", "link_notifications"}
        for pid in sorted(self.cfg.ports.keys() & before.ports.keys()):
            old, current = before.ports[pid], self.cfg.ports[pid]
            fields = sorted(name for name in Port.model_fields if getattr(old, name) != getattr(current, name))
            if fields:
                changes = {name: {"before": copy.deepcopy(getattr(old, name)),
                                  "after": copy.deepcopy(getattr(current, name))}
                           for name in fields if name in public_port_fields}
                self.event("port-edit", port_id=pid, fields=fields, changes=changes)
        fields = sorted(name for name in type(self.cfg.switch).model_fields
                        if getattr(before.switch, name) != getattr(self.cfg.switch, name))
        if fields:
            self.event("switch-edit", fields=fields)
        for vid in sorted(self.cfg.vlans.keys() | before.vlans.keys()):
            old, current = before.vlans.get(vid), self.cfg.vlans.get(vid)
            if old is None:
                self.event("vlan-create", vid=vid, fields=sorted(Vlan.model_fields))
            elif current is None:
                self.event("vlan-delete", vid=vid)
            else:
                fields = sorted(name for name in Vlan.model_fields if getattr(old, name) != getattr(current, name))
                if fields:
                    self.event("vlan-edit", vid=vid, fields=fields)

    def notify(self, kind, *, enabled=True, **details):
        event = self.event(kind, status="committed", **details)
        if not enabled or not self.gate():
            return
        for target in self.cfg.targets.values():
            cred = self.cfg.credentials[target.credential_id]
            if not target.enabled or not cred.enabled or kind not in target.types:
                continue
            if len(self.outbox) >= self.cfg.switch.queue_limit:
                self.notification_drops += 1
                self.event("notification", status="dropped-on-overflow", target_id=target.id, notification_id=event["id"], destination=event_resource_label(target))
            else:
                self.outbox.append(dict(event=copy.deepcopy(event), target_id=target.id, destination=event_resource_label(target)))
                self.event("notification", status="queued", target_id=target.id, notification_id=event["id"], destination=event_resource_label(target))

    def cancel_outbox(self, reason):
        for item in self.outbox:
            self.event("notification", status=reason, target_id=item["target_id"], notification_id=item["event"]["id"],
                **({"destination":item["destination"]} if "destination" in item else {}))
        self.outbox.clear()

    def schedule(self, eid, delay=True):
        for key in [k for k in self.jobs if k[0] == eid]:
            del self.jobs[key]
        ep = self.cfg.endpoints.get(eid)
        pid = self.cfg.attachments.get(eid)
        if ep is None or not ep.active or pid is None or not self.up(pid):
            return
        for src in ep.sources:
            self.jobs[(eid, src.id)] = Job(eid, src.id, pid, self.epoch, self.egens[eid], self.pgens[pid], src.mac,
                                         self.cfg.ports[pid].pvid if src.tag == "untagged" else src.tag,
                                         self.sim_ms + (src.initial_delay_ms if delay else src.interval_ms))

    def valid(self, job, *, _sources=None, _up_ports=None):
        ep = self.cfg.endpoints.get(job.endpoint_id)
        if ep is None or not ep.active or self.cfg.attachments.get(job.endpoint_id) != job.port_id:
            return False
        src = (_sources.get((job.endpoint_id, job.source_id)) if _sources is not None
               else next((s for s in ep.sources if s.id == job.source_id), None))
        is_up = (job.port_id in _up_ports) if _up_ports is not None else self.up(job.port_id)
        return bool(src and is_up and self.epoch == job.epoch and
                    self.egens.get(job.endpoint_id) == job.endpoint_generation and
                    self.pgens.get(job.port_id) == job.port_generation and src.mac == job.mac and
                    (self.cfg.ports[job.port_id].pvid if src.tag == "untagged" else src.tag) == job.vid)

    def observe(self, job, *, _sources=None, _up_ports=None, _fdb_heap=None, _emitted=None):
        if not self.valid(job, _sources=_sources, _up_ports=_up_ports):
            self.event("invalidated-work", endpoint_id=job.endpoint_id)
            return False
        src = (_sources[(job.endpoint_id, job.source_id)] if _sources is not None
               else next(s for s in self.cfg.endpoints[job.endpoint_id].sources if s.id == job.source_id))
        ctr = self.counters[job.port_id]
        observed_session = self.radius_sessions.get((job.port_id, job.mac))
        if observed_session is not None:
            observed_session.observation_generation = uid()
            pending = self.radius_attempts.get((job.port_id, job.mac))
            if pending is not None and pending.session_owned:
                self.retire_authentication((job.port_id, job.mac))
                observed_session.renewal_started_ms = None
        ctr["in_octets"] += src.octets
        port = self.cfg.ports[job.port_id]
        session = self.session(job.port_id, job.mac) if port.authentication.control == "auto" else None
        vid = job.vid
        allowed = port.authentication.control == "force-authorized" and vid in port.admitted
        if session is not None:
            vid = self.session_vid(session)
            allowed = src.tag == "untagged" or src.tag == vid
        if not allowed or vid not in self.cfg.vlans or vid in port.forbidden:
            ctr["in_discards"] += 1
            status = self.radius_status.get((job.port_id, job.mac), {})
            if (port.authentication.control == "auto" and session is None and len(self.radius_attempts) < 8 and
                    (port.authentication.method == "mab" or status.get("status") == "waiting-activity") and
                    status.get("retry_at_ms", 0) <= self.sim_ms):
                try:
                    self.begin_authentication(job.port_id, job.mac,
                        mab_trigger=port.authentication.method == "mab" or status.get("method") == "mab")
                except CommandError:
                    self.radius_status[(job.port_id,job.mac)] = dict(status="blocked", reason="nas-identifier-override-required",
                        retry_at_ms=self.sim_ms + self.cfg.radius.failed_cycle_retry_seconds * 1000)
            # First rejection is visible; repeating rejections are counted without unbounded logs.
            if ctr["in_discards"] == 1:
                self.event("admission-rejected", endpoint_id=job.endpoint_id, vid=job.vid, port_id=job.port_id)
            return False
        ctr["in_ucast"] += 1
        if session is not None:
            session.last_activity_ms = self.sim_ms
            session.in_octets += src.octets
            session.in_packets += 1
        key = (self.cfg.vlans[vid].fdb_id, job.mac)
        old = self.fdb.get(key)
        if old is None and len(self.fdb) >= self.cfg.switch.fdb_limit:
            self.learned_discards += 1
            if self.learned_discards == 1:
                self.event("learning-capacity", limit=self.cfg.switch.fdb_limit)
            return False
        p = self.cfg.ports[job.port_id]
        expires_at = self.sim_ms + self.cfg.switch.aging_seconds * 1000
        self.fdb[key] = dict(fdb_id=key[0], mac=job.mac, vid=vid, port_id=p.id, bridge_port=p.bridge_port,
                             if_index=p.if_index, last_seen_ms=self.sim_ms,
                             expires_at_ms=expires_at)
        if _fdb_heap is not None:
            heapq.heappush(_fdb_heap, (expires_at, key))
        if old is None or old["port_id"] != p.id:
            self.event("mac-learn" if old is None else "mac-move", mac=job.mac, vid=vid, port_id=p.id)
        if _emitted is not None:
            _emitted.append((self.sim_ms, p.id, job.mac, vid, src.octets, job.endpoint_id, job.source_id, src.ip_address, src.target_ip))
        return True

    def expire(self):
        for key, row in list(self.fdb.items()):
            if row["expires_at_ms"] <= self.sim_ms:
                del self.fdb[key]
                self.event("mac-age", mac=row["mac"], vid=row["vid"], port_id=row["port_id"])
        for key, row in list(self.arp.items()):
            if row["expires_at_ms"] <= self.sim_ms:
                del self.arp[key]
                self.event("arp-age", ip_address=row["ip_address"], mac=row["mac"], vid=row["vid"], port_id=row["port_id"])

    def _next_auto_work_ms(self):
        if not self.cfg.switch.powered_on:
            return None
        if self.radius_attempts or next(self.authentication_candidates(), None) is not None:
            return 0
        candidates = []
        if self.jobs:
            candidates.append(min(j.due for j in self.jobs.values()))
        if self.fdb:
            candidates.append(min(row["expires_at_ms"] for row in self.fdb.values()))
        if self.arp:
            candidates.append(min(row["expires_at_ms"] for row in self.arp.values()))
        for deadline in (self.authentication_retry(), self.next_session_deadline(), self.next_accounting_deadline()):
            if deadline is not None:
                candidates.append(deadline)
        return min(candidates) if candidates else None

    def advance(self, duration, *, _emitted=None):
        target = self.sim_ms + duration
        if not self.cfg.switch.powered_on:
            self.reach_time(target)
            return True
        attached_ports = set(self.cfg.attachments.values())
        up_ports = set()
        for pid, p in self.cfg.ports.items():
            if not p.admin_up or p.forced_down:
                continue
            link = self.link_peers.get(pid)
            if link is not None:
                if link["link_admin_up"] and link["peer_admin_up"] and not link["peer_forced_down"] and link["peer_switch_up"]:
                    up_ports.add(pid)
            elif p.shared_partner if p.mode == "shared" else pid in attached_ports:
                up_ports.add(pid)
        sources = {(eid, src.id): src for eid, ep in self.cfg.endpoints.items() for src in ep.sources}
        # Guard the transaction before it does any work; rejected advances publish nothing.
        estimated = 0
        for j in self.jobs.values():
            if self.valid(j, _sources=sources, _up_ports=up_ports):
                estimated += max(0, (target - j.due) // sources[(j.endpoint_id, j.source_id)].interval_ms + 1)
        estimated += sum(max(0,(target-session.accounting_next_ms)//(session.accounting_interval*1000)+1)
            for session in self.radius_sessions.values() if session.accounting_next_ms is not None)
        require(estimated <= 200000, "Advance would exceed 200,000 observations/snapshots; use smaller steps", 429)
        self.process_session_deadlines()
        self.prepare_authentication()
        if self.radius_attempts:
            return False
        heap = [(j.due, j.endpoint_id, j.source_id, j) for j in self.jobs.values()]
        heapq.heapify(heap)
        fdb_heap = [(row["expires_at_ms"], key) for key, row in self.fdb.items()]
        heapq.heapify(fdb_heap)
        arp_heap = [(row["expires_at_ms"], key) for key, row in self.arp.items()]
        heapq.heapify(arp_heap)
        while True:
            while fdb_heap:
                exp, fkey = fdb_heap[0]
                row = self.fdb.get(fkey)
                if row is not None and row["expires_at_ms"] == exp:
                    break
                heapq.heappop(fdb_heap)
            while arp_heap:
                exp, akey = arp_heap[0]
                row = self.arp.get(akey)
                if row is not None and row["expires_at_ms"] == exp:
                    break
                heapq.heappop(arp_heap)
            candidates = []
            if heap:
                candidates.append(heap[0][0])
            if fdb_heap:
                candidates.append(fdb_heap[0][0])
            if arp_heap:
                candidates.append(arp_heap[0][0])
            retry = self.authentication_retry()
            if retry is not None:
                candidates.append(retry)
            session_deadline = self.next_session_deadline()
            if session_deadline is not None:
                candidates.append(session_deadline)
            accounting_deadline = self.next_accounting_deadline()
            if accounting_deadline is not None:
                candidates.append(accounting_deadline)
            if not candidates or min(candidates) > target:
                self.reach_time(target)
                return True
            deadline = min(candidates)
            self.reach_time(deadline)
            self.process_session_deadlines()
            while fdb_heap and fdb_heap[0][0] <= self.sim_ms:
                exp, fkey = heapq.heappop(fdb_heap)
                row = self.fdb.get(fkey)
                if row is not None and row["expires_at_ms"] == exp:
                    del self.fdb[fkey]
                    self.event("mac-age", mac=row["mac"], vid=row["vid"], port_id=row["port_id"])
            while arp_heap and arp_heap[0][0] <= self.sim_ms:
                exp, akey = heapq.heappop(arp_heap)
                row = self.arp.get(akey)
                if row is not None and row["expires_at_ms"] == exp:
                    del self.arp[akey]
                    self.event("arp-age", ip_address=row["ip_address"], mac=row["mac"], vid=row["vid"], port_id=row["port_id"])
            self.prepare_authentication()
            if self.radius_attempts:
                return False
            while heap and heap[0][0] == deadline:
                _, eid, sid, job = heapq.heappop(heap)
                self.observe(job, _sources=sources, _up_ports=up_ports, _fdb_heap=fdb_heap, _emitted=_emitted)
                if self.valid(job, _sources=sources, _up_ports=up_ports):
                    source = sources[(eid, sid)]
                    following = replace(job, due=deadline + source.interval_ms)
                    self.jobs[(eid, sid)] = following
                    heapq.heappush(heap, (following.due, eid, sid, following))
                if self.radius_attempts:
                    return False
            self.accounting_tick()

    def reset_operational(self, reboot=False, announce=True, sim_ms=0):
        for key in list(self.radius_sessions):
            self.end_session(key, "management-reboot" if reboot else "administrative-reset")
        if reboot and announce:
            self.queue_accounting(8, reason="management-reboot")
        self.cancel_outbox("canceled-on-reboot" if reboot else "canceled-on-reset")
        if self.advance_operation and self.advance_operation["status"] == "waiting":
            self.advance_operation.update(status="interrupted-on-boot" if reboot else "interrupted-on-reset", waiting_reason=None)
        self.epoch = uid()
        self.sim_ms = sim_ms
        self.fdb.clear()
        self.arp.clear()
        self.comm_status.clear()
        self.jobs.clear()
        for key in list(self.radius_attempts):
            self.retire_authentication(key)
        self.radius_sessions.clear()
        self.radius_status.clear()
        self.renewal_budget.clear()
        self.renewal_budget_time = 0
        if reboot:
            self.configuration_incarnation = self.epoch
            self.pae.clear()
            self.last_auth_sessions.clear()
            self.activation = uid()
            self.credential_generations = {cid: uid() for cid in self.cfg.credentials}
            self.boot_start = time.monotonic()
            self.uptime_epoch = 0
            self.entity_last_change = 0
            self.vlan_deletes = 0
            self.vlan_times = {vid: [0, 0] for vid in self.cfg.vlans}
            self.lldp_stats = {"last_change": 0, "inserts": 0, "deletes": 0, "drops": 0, "ageouts": 0}
            self.lldp_next_rem_index.clear()
            self.stp_state = {}
            for pid, peer in list(self.link_peers.items()):
                if pid not in self.cfg.ports:
                    del self.link_peers[pid]
                elif peer.get("lldp_neighbor") is not None:
                    self.link_peers[pid] = {**peer, "lldp_neighbor": None}
        self.learned_discards = 0
        self.counters = {pid: dict(in_octets=0, in_ucast=0, in_discards=0, out_octets=0, out_ucast=0,
                                   last_change=0 if reboot else self.uptime(),
                                   discontinuity=0 if reboot else self.uptime()) for pid in self.cfg.ports}
        self.egens = {eid: uid() for eid in self.cfg.endpoints}
        self.pgens = {pid: uid() for pid in self.cfg.ports}
        for eid in self.cfg.endpoints:
            self.schedule(eid)


class Engine:
    def __init__(self, cfg, store=None, *, initial_sim_ms: int = 0):
        self.store = store
        saved = None
        if store:
            store.require_healthy()
            saved = store.load()
            if saved is not None:
                cfg = saved
        # Intake owns broad validation and detaches caller-owned input. Loaded
        # storage has already crossed its complete shape/reference boundary.
        if saved is None:
            cfg = Configuration.model_validate(cfg.model_dump(mode="json"))
        self.check_endpoint_capacity(cfg)
        self.check_source_capacity(cfg)
        self.lock = asyncio.Lock()
        self._closed = False
        self._closing = False  # RADIUS shutdown has begun: no new authentication work
        self._on_commit_extra_kv = None
        self.authentication = Authentication(self)
        self.accounting = Accounting(self)
        self.dynamic = DynamicAuthorization(self, store)
        self.idempotency = store.get("idempotency", {}) if store else {}
        for item in self.idempotency.values():
            operation = item.get("result", {}).get("advance")
            if operation and operation["status"] == "waiting":
                operation.update(status="interrupted-on-boot", waiting_reason=None)
        self.state = Runtime(cfg, revision=store.get("revision", 0) if store else 0)
        self.state.configuration_revision = store.get("configuration_revision", 0) if store else 0
        self.state.startup = split_configuration(cfg)[1]
        self.state.startup_revision = store.get("startup_revision", self.state.configuration_revision) if store else 0
        self.state.configuration_revision += 1
        if store:
            self.state.events = store.events()
            self.state.event_id = max((e["id"] for e in self.state.events), default=0)
            self.state.outbox = store.get("outbox", [])
            self.state.accounting_outbox = store.get("radius_accounting_outbox", [])
            self.state.accounting_sequence = store.get("radius_accounting_sequence", 0)
            self.state.accounting_drops = store.get("radius_accounting_drops", {})
            if len(self.state.accounting_outbox) > 1024 or len(json.dumps(self.state.accounting_outbox).encode()) > 8*1024*1024:
                raise ValueError("Invalid saved accounting queue")
        for record in list(self.state.accounting_outbox):
            if not self.state.accounting_policy_matches(record):
                self.state.accounting_outbox.remove(record)
                self.state.accounting_drop("configuration-change", record_id=record["id"])
        self.state.reset_operational(reboot=True, announce=False, sim_ms=initial_sim_ms)
        if self.state.cfg.switch.powered_on:
            self.state.event("boot")
            self.state.queue_accounting(7)
        self.state.revision += 1
        generations = self.dynamic.next_generations(self.state.cfg)
        metadata = {"radius_sender_generations": generations} if generations != self.dynamic.generations else None
        if store:
            store.commit(self.state, self.idempotency, **({"radius_metadata":metadata} if metadata else {}))
        self.dynamic.generations = generations

    @staticmethod
    def check_endpoint_capacity(cfg):
        require(len(cfg.endpoints) <= cfg.switch.endpoint_limit, "Endpoint capacity reached", 429)

    @staticmethod
    def check_source_capacity(cfg):
        require(sum(len(e.sources) for e in cfg.endpoints.values()) <= cfg.switch.source_limit, "Source capacity reached", 429)

    @property
    def closed(self):
        return self._closed

    @property
    def closing(self):
        """RADIUS shutdown has begun; no new authentication work starts."""
        return self._closing

    @property
    def storage_fault(self):
        return (self.store.fault_reason or ("storage_closed" if self.store.closed else None)) if self.store else None

    def require_storage(self):
        require(not self._closed, "Engine is closed", 503)
        if self.store:
            self.store.require_healthy()

    def storage_status(self):
        return dict(healthy=not self.storage_fault, reason=self.storage_fault,
                    snapshot="last_confirmed" if self.storage_fault else "current")

    def advance_status(self):
        operation = self.state.advance_operation
        if operation is None:
            return None
        public = {k: v for k, v in operation.items() if k != "epoch"}
        if self.storage_fault and public["status"] == "waiting":
            public.update(status="failed-on-storage", waiting_reason=None)
        return public

    async def continue_advance(self, *, _emitted=None):
        async with self.lock:
            self.require_storage()
            operation = self.state.advance_operation
            if operation and operation["status"] == "waiting" and not self.state.radius_attempts:
                try:
                    return self._execute("advance-continue", {"id": operation["id"], "epoch": operation["epoch"]}, _emitted=_emitted)
                except CommandError as error:
                    if error.status != 429:
                        raise
                    return self._execute("advance-fail", {"id": operation["id"]})

    @staticmethod
    def _redact_credential(c):
        community, auth_key, priv_key = (c.pop(k) for k in ("community", "auth_key", "priv_key"))
        if c["version"] == "2c":
            c.pop("username")
            c.pop("security_level")
            c.pop("auth_protocol")
            c.pop("priv_protocol")
            c["has_community"] = bool(community)
        else:
            if c["security_level"] != "noAuthNoPriv":
                c["has_auth_key"] = bool(auth_key)
            if c["security_level"] == "authPriv":
                c["has_priv_key"] = bool(priv_key)
        return c

    @staticmethod
    def _redact_endpoint(e):
        for src in e["sources"]:
            if src["supplicant"] is not None:
                src["supplicant"]["has_password"] = bool(src["supplicant"].pop("password", None))
                src["supplicant"]["has_machine_password"] = bool(src["supplicant"].pop("machine_password", None))
        return e

    @staticmethod
    def _redact_material(material):
        cert_pem = material.get("certificate")
        csr_pem = material.get("csr")
        for name in ("certificate", "private_key", "key_password"):
            material["has_" + name] = bool(material.pop(name))
        material["has_csr"] = bool(csr_pem)
        material["status"] = "pending_csr" if (material["kind"] == "client" and not material["has_certificate"] and material["has_csr"]) else "ready"
        if material["kind"] == "client":
            from .csr import suggested_eap_identity
            material["suggested_identity"] = suggested_eap_identity(cert_pem, csr_pem)
        else:
            material["suggested_identity"] = None
        return material

    @staticmethod
    def _redact_template(template):
        template["profile"]["has_password"] = bool(template["profile"].pop("password", None))
        template["profile"]["has_machine_password"] = bool(template["profile"].pop("machine_password", None))
        return template

    @staticmethod
    def _redact_ca(ca):
        ca["has_password"] = bool(ca.pop("password", None))
        return ca

    @staticmethod
    def _attachments_by_port(cfg):
        by_port = defaultdict(list)
        for eid, pid in cfg.attachments.items():
            by_port[pid].append(eid)
        return by_port

    @staticmethod
    def _public_link(peer):
        if peer is None:
            return None
        return {
            "link_id": peer["link_id"],
            "peer_switch_id": peer["peer_switch_id"],
            "peer_switch_name": peer.get("peer_switch_name", peer["peer_switch_id"]),
            "peer_port_id": peer["peer_port_id"],
            "peer_port_name": peer.get("peer_port_name", peer["peer_port_id"]),
            "speed_mbps": peer["speed_mbps"],
            "admin_up": peer["link_admin_up"],
            "stp_state": peer.get("stp_state", "down"),
            "stp_blocked": bool(peer.get("stp_blocked", False)),
            "lldp_neighbor": copy.deepcopy(peer["lldp_neighbor"]) if peer.get("lldp_neighbor") else None,
        }

    def arp_snapshot(self):
        s = self.state
        cfg = s.cfg
        if not cfg.switch.powered_on:
            return []
        rows = []
        static_keys = set()
        for entry in cfg.static_arp.values():
            port = cfg.ports.get(entry.port_id)
            if port is None:
                continue
            static_keys.add((entry.vid, entry.ip_address))
            rows.append({
                "id": entry.id,
                "ip_address": entry.ip_address,
                "mac": entry.mac,
                "vid": entry.vid,
                "port_id": port.id,
                "port_name": port.name,
                "bridge_port": port.bridge_port,
                "if_index": port.if_index,
                "entry_type": "static",
                "last_seen_ms": None,
                "remaining_ms": None,
                "updated_uptime": 0,
            })
        for key, row in s.arp.items():
            if key in static_keys or row["expires_at_ms"] <= s.sim_ms:
                continue
            port = cfg.ports.get(row["port_id"])
            if port is None:
                continue
            rows.append({
                "id": None,
                "ip_address": row["ip_address"],
                "mac": row["mac"],
                "vid": row["vid"],
                "port_id": port.id,
                "port_name": port.name,
                "bridge_port": port.bridge_port,
                "if_index": port.if_index,
                "entry_type": "dynamic",
                "last_seen_ms": row["last_seen_ms"],
                "remaining_ms": max(0, row["expires_at_ms"] - s.sim_ms),
                "updated_uptime": row.get("updated_uptime", 0),
            })
        rows.sort(key=lambda r: (r["vid"], tuple(int(o) for o in r["ip_address"].split("."))))
        return rows

    def lldp_snapshot(self):
        s = self.state
        if not s.cfg.switch.powered_on:
            return []
        neighbors = []
        for pid, peer in s.link_peers.items():
            nb = peer.get("lldp_neighbor")
            port = s.cfg.ports.get(pid)
            if nb is not None and port is not None:
                neighbors.append({
                    "local_port_id": pid,
                    "local_port_name": port.name,
                    "local_bridge_port": port.bridge_port,
                    "peer_switch_id": peer["peer_switch_id"],
                    "peer_port_id": peer["peer_port_id"],
                    **nb,
                })
        neighbors.sort(key=lambda r: (r["local_bridge_port"], r["rem_index"]))
        return neighbors

    def resource_snapshot(self, key, item_id=None):
        s = self.state
        cfg = s.cfg
        if key == "ports":
            if item_id is not None:
                port = cfg.ports.get(item_id)
                if port is None:
                    return None
                attachments = [eid for eid, pid in cfg.attachments.items() if pid == item_id]
                carrier = s.carrier(item_id)
                learned = sum(1 for r in s.fdb.values() if r["port_id"] == item_id)
                data = port.model_dump(mode="json")
                data.update(carrier=carrier, operational_up=s.up(item_id),
                            attachments=attachments, link=self._public_link(s.link_peers.get(item_id)),
                            learned_count=learned, counters=s.counters[item_id].copy())
                return {"revision": s.revision, "data": data}
            by_port = self._attachments_by_port(cfg)
            learned_counts = Counter(r["port_id"] for r in s.fdb.values())
            ports = {}
            for pid, port in cfg.ports.items():
                attachments = by_port.get(pid, [])
                carrier = s.carrier(pid)
                p = port.model_dump(mode="json")
                p.update(carrier=carrier, operational_up=s.up(pid),
                         attachments=list(attachments), link=self._public_link(s.link_peers.get(pid)),
                         learned_count=learned_counts[pid], counters=s.counters[pid].copy())
                ports[pid] = p
            return {"revision": s.revision, "data": ports}
        if key == "endpoints":
            if item_id is not None:
                ep = cfg.endpoints.get(item_id)
                if ep is None:
                    return None
                return {"revision": s.revision, "data": self._redact_endpoint(ep.model_dump(mode="json"))}
            return {"revision": s.revision, "data": {eid: self._redact_endpoint(ep.model_dump(mode="json"))
                                                     for eid, ep in cfg.endpoints.items()}}
        if key == "vlans":
            if item_id is not None:
                if not item_id.isdigit() or (len(item_id) > 1 and item_id.startswith("0")):
                    return None
                vlan = cfg.vlans.get(int(item_id))
                if vlan is None:
                    return None
                return {"revision": s.revision, "data": vlan.model_dump(mode="json")}
            return {"revision": s.revision, "data": {str(vid): v.model_dump(mode="json") for vid, v in cfg.vlans.items()}}
        if key == "fdb":
            return {"revision": s.revision, "data": [dict(r, remaining_ms=max(0, r["expires_at_ms"] - s.sim_ms)) for r in s.fdb.values()]}
        if key == "arp":
            return {"revision": s.revision, "data": self.arp_snapshot(), "interfaces": switch_l3_interfaces(cfg)}
        if key == "switch":
            return {"revision": s.revision, "data": cfg.switch.model_dump(mode="json")}
        if key == "snmp":
            return {"revision": s.revision, "data": cfg.snmp.model_dump(mode="json")}
        if key == "credentials":
            return {"revision": s.revision, "data": {cid: self._redact_credential(c.model_dump(mode="json"))
                                                     for cid, c in cfg.credentials.items()}}
        if key == "groups":
            return {"revision": s.revision, "data": {gid: g.model_dump(mode="json") for gid, g in cfg.groups.items()}}
        if key == "views":
            return {"revision": s.revision, "data": {vid: v.model_dump(mode="json") for vid, v in cfg.views.items()}}
        if key == "targets":
            return {"revision": s.revision, "data": {tid: t.model_dump(mode="json") for tid, t in cfg.targets.items()}}
        snapshot = self.snapshot(diagnostics=False)
        if item_id is not None:
            if item_id not in snapshot[key]:
                return None
            return {"revision": snapshot["revision"], "data": snapshot[key][item_id]}
        return {"revision": snapshot["revision"], "data": snapshot[key]}

    def snapshot(self, *, diagnostics=True):
        s = self.state
        data = s.cfg.model_dump(mode="json")
        # Resource projections share serialization/redaction, but do not own a
        # native-helper integrity audit whose result they discard. Full state
        # remains fresh; native execution retains its independent pre-use gate.
        if diagnostics:
            from .radius import eap_capability
            data["radius"]["eap_capability"] = eap_capability()
        data["radius"]["server_status"] = self.authentication.server_status()

        try:
            resolve_nas_identity(s.cfg)
            data["radius"]["nas_identity_ready"] = True
        except RadiusError:
            data["radius"]["nas_identity_ready"] = False
        for target in [*data["radius"]["servers"], *data["radius"]["accounting"]["targets"], *data["radius"]["dynamic_authorization"]["senders"]]:
            target["has_secret"] = bool(target.pop("secret"))
        for material in data["radius"]["materials"].values():
            self._redact_material(material)
        for template in data["radius"]["templates"].values():
            self._redact_template(template)
        for ca in data["radius"]["certificate_authorities"].values():
            self._redact_ca(ca)
        for endpoint in data["endpoints"].values():
            self._redact_endpoint(endpoint)
        for c in data["credentials"].values():
            self._redact_credential(c)
        data.update(revision=s.revision, configuration_revision=s.configuration_revision, simulation_ms=s.sim_ms, uptime=s.uptime(), epoch=s.epoch,
                    powered_on=s.cfg.switch.powered_on,
                    fdb=[dict(r, remaining_ms=max(0, r["expires_at_ms"] - s.sim_ms)) for r in s.fdb.values()],
                    arp=self.arp_snapshot(),
                    l3_interfaces=switch_l3_interfaces(s.cfg),
                    endpoint_communications={f"{eid}:{sid}": v.copy() for (eid, sid), v in s.comm_status.items()},
                    counters=dict(learning_discards=s.learned_discards, notification_drops=s.notification_drops, vlan_deletes=s.vlan_deletes),
                    queued_notifications=len(s.outbox), storage_status=self.storage_status())
        data["configuration_status"] = dict(unsaved=s.configuration_dirty, startup_revision=s.startup_revision)
        data["advance"] = self.advance_status()
        data["radius"]["dynamic_status"] = self.dynamic.status()
        data["radius"]["accounting_status"] = dict(queued=len(s.accounting_outbox), drops=s.accounting_drops.copy(),
            records=[{name: record[name] for name in ("id", "sequence", "session_id", "status_type", "simulation_ms", "status", "attempts", "late")} for record in s.accounting_outbox[:100]])
        data["authentication_clients"] = [dict(port_id=pid, mac=mac, **{k:v for k,v in status.items() if not k.startswith("_")}) for (pid, mac), status in s.radius_status.items()]
        data["authentication_sessions"] = [dict(id=session.id, port_id=session.port_id, mac=session.mac,
            method=session.method, vid=s.session_vid(session), source=session.policy.source,
            started_ms=session.started_ms, last_activity_ms=session.last_activity_ms,
            in_octets=session.in_octets, in_packets=session.in_packets,
            lease_deadline_ms=session.lease_deadline_ms, idle_deadline_ms=s.session_deadlines(session)[0],
            reauthentication_deadline_ms=s.session_deadlines(session)[2],
            response=copy.deepcopy(getattr(session, "response", None)))
            for session in s.radius_sessions.values()]
        by_port = self._attachments_by_port(s.cfg)
        learned_counts = Counter(r["port_id"] for r in s.fdb.values())
        for pid, p in data["ports"].items():
            attachments = by_port.get(pid, [])
            carrier = s.carrier(pid)
            p.update(carrier=carrier, operational_up=s.up(pid),
                     attachments=list(attachments), link=self._public_link(s.link_peers.get(pid)),
                     learned_count=learned_counts[pid], counters=s.counters[pid].copy())
        data["lldp_neighbors"] = self.lldp_snapshot()
        data["lldp_stats"] = s.lldp_stats.copy()
        return data

    def export(self):
        c = self.state.cfg.model_dump(mode="json")
        # Deployment identity, security and destinations are deliberately absent.
        for port in c["ports"].values():
            port.pop("authentication")
        for endpoint in c["endpoints"].values():
            for source in endpoint["sources"]:
                source.pop("supplicant")
        return {"schema_version": 1, "ports": c["ports"], "vlans": c["vlans"], "endpoints": c["endpoints"],
                "attachments": c["attachments"], "paused": c["paused"],
                "lab_settings": {k: c["switch"][k] for k in ("legacy_vlan", "aging_seconds")}}

    async def execute(self, action, payload=None, expected=None, key=None, expected_config=None, *, _emitted=None, _occupied_ips=None):
        payload = payload or {}
        async with self.lock:
            return self._execute(action, payload, expected, key, expected_config, _emitted=_emitted, _occupied_ips=_occupied_ips)

    async def close_radius(self, deadline_seconds=5):
        """Shut RADIUS down in one order: stop authentication so no grant can follow,
        end sessions and queue Accounting-Off, drain accounting, then close."""
        self._closing = True
        await self.authentication.stop()
        if not self.storage_fault and not self._closed:
            await self.execute("radius-shutdown")
            await self.accounting.drain(deadline_seconds)
        self._closed = True
        await self.accounting.stop()

    async def close_authentication(self):
        """Close without the accounting drain (tests and storage faults)."""
        self._closed = True
        await self.authentication.stop()

    def _cancel_inactive_work(self):
        self.authentication.cancel_inactive()
        self.accounting.cancel_inactive()
    def set_locked(self, bindings, includes):
        """Plan and commit while the caller holds io_lock then this engine's lock.

        The adapter claims its response ticket before entering this synchronous
        transaction. There is no await between this method and response completion.
        """
        self.require_storage()
        require(self.lock.locked(), "SET requires the engine lock", 500)
        plan = plan_set(self.state.cfg, bindings, includes)
        self.commit_set_locked(plan)
        return plan

    def commit_set_locked(self, plan):
        self.require_storage()
        require(self.lock.locked() and plan.before is self.state.cfg, "Stale SET plan", 500)
        if plan.changed:
            self._execute("snmp-set", plan)

    _CFG_READONLY_ACTIONS = frozenset({
        "advance", "advance-continue", "advance-cancel", "advance-fail", "job", "clear", "arp-clear",
        "save-startup", "reboot", "import", "snmp-set", "coldStart", "test-notification",
        "notification-result", "radius-dynamic", "accounting-prune", "accounting-event",
        "accounting-result", "radius-shutdown", "source-authentication", "radius-session-action",
        "radius-begin", "radius-discover", "radius-pae-events", "radius-result",
        "sync-topology", "propagate-frames",
    })

    def _execute(self, action, payload, expected=None, key=None, expected_config=None, radius_updates=None, *, _emitted=None, _occupied_ips=None):
        self.require_storage()
        if action in ("accounting-event", "accounting-result") and not any(item["id"] == payload["id"] for item in self.state.accounting_outbox):
            return {"current": False, "revision": self.state.revision, "configuration_revision": self.state.configuration_revision, "simulation_ms": self.state.sim_ms}
        if action in ("radius-result", "radius-pae-events"):
            identity = (payload["port_id"], payload["mac"])
            attempt = self.state.current_attempt(identity, payload["attempt_id"])
            if attempt is None:
                return dict(accepted=False, reason="stale-attempt", revision=self.state.revision,
                            configuration_revision=self.state.configuration_revision, simulation_ms=self.state.sim_ms)
        if action == "advance" and payload.get("automatic") and (
                self.state.radius_attempts or self.state.advance_operation and self.state.advance_operation["status"] == "waiting"):
            return dict(revision=self.state.revision, configuration_revision=self.state.configuration_revision,
                        simulation_ms=self.state.sim_ms, advance=self.advance_status())
        if (action == "advance" and payload.get("automatic") and
                expected is None and expected_config is None and key is None and radius_updates is None):
            duration = payload.get("duration_ms")
            require(type(duration) is int and 0 < duration <= 86400000, "Duration must be 1–86400000 ms", 422)
            old = self.state
            target = old.sim_ms + duration
            next_work = old._next_auto_work_ms()
            current_epoch = int((time.monotonic() - old.boot_start) * 100) // 2**32
            if (next_work is None or next_work > target) and current_epoch == old.uptime_epoch:
                # Idle automatic clock tick: publish a shallow Runtime with updated ephemeral
                # sim_ms without deep-copying state or issuing a redundant SQLite fsync.
                s = copy.copy(old)
                if s.renewal_budget:
                    s.renewal_budget = {}
                s.renewal_budget_time = target
                s.sim_ms = target
                self.state = s
                return dict(revision=s.revision, configuration_revision=s.configuration_revision, simulation_ms=s.sim_ms)
        signature = hashlib.sha256(json.dumps([action, payload], sort_keys=True).encode()).hexdigest() if key else None
        if key and key in self.idempotency:
            prior = self.idempotency[key]
            require(prior["signature"] == signature, "Idempotency key was used for another command")
            require(prior.get("configuration_incarnation", self.state.configuration_incarnation) == self.state.configuration_incarnation,
                    "Command belongs to an earlier running configuration; use a new idempotency key")
            return prior["result"]
        require(expected is None or expected == self.state.revision, "Stale state revision; reload and retry")
        require(expected_config is None or expected_config == self.state.configuration_revision, "Configuration changed while editing; reload and retry")
        old = self.state
        # Records own immutable captured payloads; share immutable/replaced structures
        # via copy-on-write memo so frequent runtime ticks avoid full deepcopies.
        memo = {
            id(old.events): old.events.copy(),
            id(old.startup): old.startup,
            id(old.jobs): old.jobs.copy(),
            id(old.fdb): old.fdb.copy(),
            id(old.arp): old.arp.copy(),
            id(old.comm_status): old.comm_status.copy(),
            id(old.egens): old.egens.copy(),
            id(old.pgens): old.pgens.copy(),
            id(old.credential_generations): old.credential_generations.copy(),
            id(old.counters): {k: v.copy() for k, v in old.counters.items()},
            id(old.vlan_times): {k: v.copy() for k, v in old.vlan_times.items()},
            id(old.link_peers): {k: v.copy() for k, v in old.link_peers.items()},
            id(old.lldp_stats): old.lldp_stats.copy(),
            id(old.lldp_next_rem_index): old.lldp_next_rem_index.copy(),
            id(old.stp_state): old.stp_state.copy(),
        }
        if action in self._CFG_READONLY_ACTIONS:
            memo[id(old.cfg)] = old.cfg
        s = copy.deepcopy(old, memo)
        affected_e, affected_p = set(), set()
        result = self._apply(s, action, payload, affected_e, affected_p, _emitted=_emitted, _occupied_ips=_occupied_ips)
        # Published cfg is known-valid. _apply validates changed inputs and
        # their dependency closure before reconciliation or durable publication.
        if action in ("snmp-set", "port-edit", "port-bulk-edit", "switch-edit", "vlan-create", "vlan-edit", "vlan-delete"):
            s.configuration_events(old.cfg)
        s.reconcile_authentication(old)
        s.reconcile_accounting(old)
        if action in ("reboot", "power-on"):
            s.queue_accounting(7)
        cfg_changed = s.cfg is not old.cfg
        if action not in ("reboot", "power-on") and cfg_changed:
            lifecycle = lambda c: (c.snmp, c.switch.identity.sys_object_id)
            if lifecycle(s.cfg) != lifecycle(old.cfg):
                s.activation = uid()
            s.credential_generations = {}
            for cid, credential in s.cfg.credentials.items():
                before = old.cfg.credentials.get(cid)
                policy = incoming_policy(s.cfg, credential)
                old_policy = incoming_policy(old.cfg, before) if before else None
                view_id = policy.writing.view_id if policy else None
                # Group labels are not authorization. Policy and selected-view
                # changes invalidate every member, including remove/restore ABA.
                auth_policy = lambda p: (p.polling, p.writing, getattr(p, "minimum_security_level", None)) if p else None
                changed_policy = auth_policy(policy) != auth_policy(old_policy)
                changed_view = s.cfg.views.get(view_id) != old.cfg.views.get(view_id)
                s.credential_generations[cid] = (uid() if credential != before or changed_policy or changed_view
                    else old.credential_generations[cid])
        if cfg_changed and entity_inventory(s.cfg) != entity_inventory(old.cfg):
            s.entity_last_change = s.uptime()
        if action not in ("advance", "job", "reboot", "shutdown", "power-on", "notification-result", "coldStart", "test-notification", "propagate-frames"):
            boot_sync = action == "sync-topology" and bool(payload.get("boot"))
            for pid in old.cfg.ports.keys() | s.cfg.ports.keys():
                before = pid in old.cfg.ports and old.up(pid)
                after = pid in s.cfg.ports and s.up(pid)
                if before != after:
                    affected_p.add(pid)
                    if not boot_sync:
                        if pid in s.counters:
                            s.counters[pid]["last_change"] = s.uptime()
                        p = s.cfg.ports.get(pid) or old.cfg.ports[pid]
                        s.notify("linkUp" if after else "linkDown", enabled=p.link_notifications,
                                 port_id=pid, if_index=p.if_index, admin=1 if p.admin_up else 2,
                                 before=1 if before else 2, after=1 if after else 2)
            for fkey, row in list(s.fdb.items()):
                if row["port_id"] not in s.cfg.ports or row["vid"] not in s.cfg.vlans or not s.up(row["port_id"]) or (row["vid"] not in s.cfg.ports[row["port_id"]].admitted and not any(session.port_id == row["port_id"] and s.session_vid(session) == row["vid"] for session in s.radius_sessions.values())):
                    del s.fdb[fkey]
            for akey, row in list(s.arp.items()):
                if row["port_id"] not in s.cfg.ports or row["vid"] not in s.cfg.vlans or not s.up(row["port_id"]) or (row["vid"] not in s.cfg.ports[row["port_id"]].admitted and not any(session.port_id == row["port_id"] and s.session_vid(session) == row["vid"] for session in s.radius_sessions.values())):
                    del s.arp[akey]
            for ckey in list(s.comm_status):
                ceid, csid = ckey
                ep_item = s.cfg.endpoints.get(ceid)
                if (ep_item is None or not ep_item.active or ceid not in s.cfg.attachments
                        or not any(src.id == csid and src.target_ip for src in ep_item.sources)):
                    del s.comm_status[ckey]
            for pid in affected_p & s.cfg.ports.keys():
                s.pgens[pid] = uid()
            for eid in affected_e:
                s.egens[eid] = uid()
            affected_e.update(eid for eid, pid in old.cfg.attachments.items() if pid in affected_p)
            affected_e.update(eid for eid, pid in s.cfg.attachments.items() if pid in affected_p)
            for eid in affected_e:
                s.schedule(eid)
            for vid in s.cfg.vlans:
                if vid not in old.cfg.vlans:
                    s.vlan_times[vid] = [s.uptime(), s.uptime()]
                elif s.cfg.vlans[vid] != old.cfg.vlans[vid] or any(
                        {p.id for p in old.cfg.ports.values() if vid in getattr(p, field)} !=
                        {p.id for p in s.cfg.ports.values() if vid in getattr(p, field)}
                        for field in ("admitted", "untagged", "forbidden")) or (
                        {p.id for p in old.cfg.ports.values() if p.pvid == vid} !=
                        {p.id for p in s.cfg.ports.values() if p.pvid == vid}):
                    s.vlan_times[vid][1] = s.uptime()
        if cfg_changed or s.radius_sessions != old.radius_sessions:
            for vid in s.cfg.vlans.keys() & old.cfg.vlans.keys():
                if current_vlan_ports(s, vid) != current_vlan_ports(old, vid):
                    s.vlan_times[vid][1] = s.uptime()
        if cfg_changed:
            for vid in list(s.vlan_times):
                if vid not in s.cfg.vlans:
                    del s.vlan_times[vid]
        current_epoch = int((time.monotonic() - s.boot_start) * 100) // 2**32
        if current_epoch != s.uptime_epoch:
            s.uptime_epoch = current_epoch
            s.vlan_times = {v: [0, 0] for v in s.cfg.vlans}
        if not s.gate() or (cfg_changed and (s.cfg.credentials != old.cfg.credentials or s.cfg.targets != old.cfg.targets)):
            s.cancel_outbox("canceled-on-configuration")
        s.revision += 1
        durable = action not in ("advance", "job", "arp-clear", "notification-result", "coldStart", "test-notification", "radius-begin", "radius-result", "radius-pae-events", "radius-discover", "source-authentication", "radius-session-action", "accounting-prune", "accounting-event", "accounting-result", "radius-shutdown", "radius-dynamic", "advance-continue", "advance-cancel", "advance-fail", "sync-topology", "propagate-frames")
        if durable:
            s.configuration_revision += 1
        if action == "save-startup":
            s.startup = split_configuration(s.cfg)[1]
            s.startup_revision = s.configuration_revision
        elif action in ("port-create", "port-delete"):
            # Save only this inventory's default/new or removed policy rows.
            s.startup = reconciled_startup(s.startup, split_configuration(s.cfg)[0]["ports"])
            s.startup_revision = s.configuration_revision
        if durable:
            lab, logical = split_configuration(s.cfg)
            s.configuration_dirty = logical != reconciled_startup(s.startup, lab["ports"])
        result = dict(result or {}, revision=s.revision, configuration_revision=s.configuration_revision, simulation_ms=s.sim_ms)
        if key or (s.advance_operation and self.idempotency):
            idem = copy.deepcopy(self.idempotency)
            if s.advance_operation:
                public_operation = {k:v for k,v in s.advance_operation.items() if k != "epoch"}
                for entry in idem.values():
                    prior_operation = entry["result"].get("advance")
                    if prior_operation and prior_operation["id"] == s.advance_operation["id"]:
                        entry["result"].update(advance=public_operation.copy(), simulation_ms=s.advance_operation["reached_ms"])
            if key:
                idem[key] = dict(signature=signature, result=result)
                if action not in ("save-startup", "reboot", "shutdown", "power-on", "port-create", "port-delete") and split_configuration(old.cfg)[1] != split_configuration(s.cfg)[1]:
                    idem[key]["configuration_incarnation"] = s.configuration_incarnation
                idem = dict(list(idem.items())[-256:])
        else:
            idem = self.idempotency
        updates = self.dynamic.transaction_updates(action, s.cfg, radius_updates)
        extra_kv = self._on_commit_extra_kv(s, durable, action) if self._on_commit_extra_kv else None
        if self.store:
            try:
                self.store.commit(s, idem, durable=durable, **({"radius_metadata":updates} if updates else {}),
                                  **({"save_startup":True} if action in ("save-startup", "port-create", "port-delete") else {}),
                                  **({"extra_kv":extra_kv} if extra_kv else {}))
            except Exception:
                if self.storage_fault:
                    self._cancel_inactive_work()
                raise
        self.state, self.idempotency = s, idem
        self.dynamic.publish(updates)
        self.authentication.sync_health()
        self._cancel_inactive_work()
        return result

    def _apply(self, s, action, d, es, ps, *, _emitted=None, _occupied_ips=None):
        cfg = s.cfg

        def get(collection, ident):
            require(ident in collection, "Resource not found", 404)
            return collection[ident]

        def occupied_ips(extra=()):
            used = set(extra)
            for iface in switch_l3_interfaces(cfg):
                used.add(iface["ip_address"])
            for ep_item in cfg.endpoints.values():
                for s_item in ep_item.sources:
                    if s_item.ip_address:
                        used.add(s_item.ip_address)
            return used

        def source_vid_hint(src_dict, eid=None):
            tag = src_dict.get("tag", "untagged")
            if tag == "untagged":
                pid = cfg.attachments.get(eid) if eid else None
                if pid and pid in cfg.ports:
                    return cfg.ports[pid].pvid
                return 1
            try:
                return int(tag)
            except (TypeError, ValueError):
                return 1

        if action in ACCESS_ACTIONS:
            return apply_access(self, s, action, d)
        if action == "snmp-set":
            cfg = s.cfg = d.candidate.model_copy(deep=True)
            ps.update(d.affected_ports)
            es.update(e.id for e in cfg.endpoints.values()
                      if any(src.tag in d.creates | d.deletes for src in e.sources))
            s.vlan_deletes += len(d.deletes)
            s.event("snmp-set", assignments=len(d.assignments))
            for pid, action in d.pae_actions:
                if action == "initialize":
                    for key in [key for key in s.radius_sessions if key[0]==pid]:s.end_session(key,"port-initialized",cause=21)
                    for key,attempt in list(s.radius_attempts.items()):
                        if key[0]==pid:
                            s.retire_authentication(key)
                    for key in [key for key in s.radius_status if key[0]==pid]:s.radius_status.pop(key,None)
                    s.pae_port(pid).update(state=1,backend=7)
                elif cfg.ports[pid].authentication.control == "auto":
                    for key in [key for key in s.radius_sessions if key[0]==pid]:
                        s.retire_authentication(key)
                        s.request_renewal(key,automatic=False)
                if cfg.ports[pid].authentication.control == "auto" and s.up(pid):
                    for address in sorted({source.mac for eid in s.attached(pid) for source in cfg.endpoints[eid].sources}):
                        if s.session(pid,address) is None:
                            try:s.begin_authentication(pid,address)
                            except CommandError:
                                s.radius_status[(pid,address)] = dict(status="blocked",reason="local-configuration-error")
                control = cfg.ports[pid].authentication.control
                if action == "initialize" and control == "auto" and not any(key[0]==pid for key in s.radius_attempts):
                    s.pae_port(pid).update(state=3 if s.up(pid) else 2,backend=6)
                if control != "auto":s.pae_port(pid).update(state=8 if control=="force-authorized" else 9,backend=6)
                s.event("pae-"+action,port_id=pid)
            return
        if action == "endpoint-create":
            ep_in = copy.deepcopy(d)
            extra_ips = _occupied_ips or ()
            used = occupied_ips(extra_ips)
            for src_dict in ep_in.get("sources") or []:
                if isinstance(src_dict, dict):
                    if "ip_address" not in src_dict:
                        ip = allocate_lab_ip(source_vid_hint(src_dict), used)
                        src_dict["ip_address"] = ip
                        used.add(ip)
                    elif src_dict.get("ip_address"):
                        used.add(str(src_dict["ip_address"]).strip())
            ep = Endpoint.model_validate(ep_in)
            require(ep.id not in cfg.endpoints, "Endpoint ID already exists")
            cfg.endpoints[ep.id] = ep
            for source in ep.sources:
                cfg.check_profile(source.supplicant)
            self.check_endpoint_capacity(cfg)
            self.check_source_capacity(cfg)
            es.add(ep.id)
            s.event("endpoint-created", endpoint_id=ep.id)
            return {"id": ep.id}
        if action.startswith("endpoint-") or action in ("attach", "detach"):
            eid = d["id"]
            ep = get(cfg.endpoints, eid)
            before_port = cfg.attachments.get(eid)
            if action == "endpoint-delete":
                require(eid not in cfg.attachments, "Disconnect the endpoint before deleting it")
                del cfg.endpoints[eid]
                es.add(eid)
            elif action == "endpoint-edit":
                patch = copy.deepcopy(d["patch"])
                extra_ips = _occupied_ips or ()
                require(not set(patch) - {"name", "metadata", "active", "sources"}, "Unsupported endpoint field", 422)
                if "sources" in patch:
                    saved = {src.id: src for src in ep.sources}
                    used = occupied_ips(extra_ips)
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
                                # If caller explicitly cleared ip_address to L2-only, clear stale target_ip too.
                                src_copy["target_ip"] = None if not src_copy.get("ip_address") else prev.target_ip
                        else:
                            if "ip_address" not in src_copy:
                                ip = allocate_lab_ip(source_vid_hint(src_copy, eid), used)
                                src_copy["ip_address"] = ip
                                used.add(ip)
                        if src_copy.get("ip_address"):
                            used.add(str(src_copy["ip_address"]).strip())
                        merged_sources.append(src_copy)
                    patch["sources"] = merged_sources
                cfg.endpoints[eid] = Endpoint.model_validate({**ep.model_dump(), **patch, "revision": ep.revision+1})
                if "sources" in patch:
                    for source in cfg.endpoints[eid].sources:
                        cfg.check_profile(source.supplicant)
                    self.check_source_capacity(cfg)
                if {"sources", "active"} & patch.keys():
                    es.add(eid)
            elif action == "endpoint-clone":
                clone = ep.model_dump()
                clone.update(id=uid(), name=d.get("name") or ep.name + " copy", revision=0)
                used = occupied_ips(_occupied_ips or ())
                for src in clone["sources"]:
                    src["id"] = uid()
                    if not d.get("preserve_macs", False):
                        src["mac"] = "02:" + bytes.fromhex(uid().replace("-", "")[:10]).hex(":")
                    if src.get("ip_address"):
                        new_ip = allocate_lab_ip(source_vid_hint(src, eid), used)
                        src["ip_address"] = new_ip
                        used.add(new_ip)
                return self._apply(s, "endpoint-create", clone, es, ps, _occupied_ips=_occupied_ips)
            elif action == "attach":
                pid = d["port_id"]
                p = get(cfg.ports, pid)
                require(pid not in s.link_peers, "Disconnect the inter-switch link before attaching an endpoint")
                require(p.mode == "shared" or not [e for e in s.attached(pid) if e != eid], "Direct port already has an endpoint")
                cfg.attachments[eid] = pid
                es.add(eid)
            elif action == "detach":
                cfg.attachments.pop(eid, None)
                es.add(eid)
            if action in ("attach", "detach"):
                after_port = cfg.attachments.get(eid)
                if before_port != after_port:
                    s.event(action, endpoint_id=eid, before_port_id=before_port, after_port_id=after_port)
            else:
                s.event(action, endpoint_id=eid, endpoint_name=cfg.endpoints[eid].name if eid in cfg.endpoints else ep.name)
            return {"id": eid}
        if action == "port-create":
            require(not set(d) - {"name", "speed", "mtu"}, "Unsupported port field", 422)
            require(len(cfg.ports) < 256, "Port limit reached (256)", 429)
            require(cfg.switch.next_bridge_port <= 65535, "Bridge port identity space exhausted", 429)
            require(cfg.switch.next_if_index <= 2147483647, "Interface identity space exhausted", 429)
            p = Port(bridge_port=cfg.switch.next_bridge_port, if_index=cfg.switch.next_if_index,
                     **{"name": f"Ethernet{cfg.switch.next_bridge_port}", **d})
            cfg.ports[p.id] = p
            cfg.switch.port_count += 1
            cfg.switch.next_bridge_port += 1
            cfg.switch.next_if_index += 1
            s.counters[p.id] = dict(in_octets=0, in_ucast=0, in_discards=0, out_octets=0, out_ucast=0,
                                   last_change=s.uptime(), discontinuity=s.uptime())
            ps.add(p.id)
            s.event("port-create", port_id=p.id)
            return {"id": p.id}
        if action == "port-delete":
            pid = d["id"]
            p = get(cfg.ports, pid)
            # Capture Stop and public history before removing their port context.
            for key in [key for key in s.radius_sessions if key[0] == pid]:
                s.end_session(key, "port-deleted", cause=6)
            for key in [key for key in s.radius_attempts if key[0] == pid]:
                s.retire_authentication(key)
            for eid in s.attached(pid):
                del cfg.attachments[eid]
                es.add(eid)
                s.event("detach", endpoint_id=eid, before_port_id=pid, after_port_id=None)
            s.event("port-delete", port_id=pid)
            del cfg.ports[pid]
            for sid_arp, entry in list(cfg.static_arp.items()):
                if entry.port_id == pid:
                    del cfg.static_arp[sid_arp]
            for akey, arow in list(s.arp.items()):
                if arow["port_id"] == pid:
                    del s.arp[akey]
            cfg.switch.port_count -= 1
            for rows in (s.counters, s.pgens, s.pae, s.last_auth_sessions, s.link_peers, s.lldp_next_rem_index):
                rows.pop(pid, None)
            for rows in (s.radius_status, s.renewal_budget):
                for key in [key for key in rows if key[0] == pid]:
                    del rows[key]
            ps.add(pid)
            return {"id": pid}
        if action == "port-edit":
            pid, patch = d["id"], d["patch"]
            p = get(cfg.ports, pid)
            lldp_fields = {
                "lldp_mode", "lldp_notification_enable", "lldp_port_id_subtype",
                "lldp_port_id_override", "lldp_port_desc_override", "lldp_tx_tlvs",
            }
            require(not set(patch) - ({"name", "alias", "admin_up", "mode", "shared_partner", "forced_down", "speed", "mtu", "pvid", "admitted", "untagged", "forbidden", "link_notifications", "authentication"} | lldp_fields), "Unsupported port field", 422)
            if isinstance(patch.get("lldp_tx_tlvs"), dict):
                if any(v is None for v in patch["lldp_tx_tlvs"].values()):
                    configuration_error("LLDP TLV transmit flags must be boolean values")
                patch = {**patch, "lldp_tx_tlvs": {**p.lldp_tx_tlvs.model_dump(), **patch["lldp_tx_tlvs"]}}
            if patch.get("mode") == "shared" and p.mode != "shared":
                patch = {**patch, "shared_partner": True}
            if patch.get("mode") == "direct":
                require(len(s.attached(pid)) <= 1, "Disconnect extra endpoints before selecting direct mode")
            if "pvid" in patch and patch["pvid"] != p.pvid and "untagged" not in patch:
                patch = {**patch, "untagged": sorted((set(p.untagged) - {p.pvid}) | {patch["pvid"]})}
            cfg.ports[pid] = Port.model_validate({**p.model_dump(), **patch})
            if {"pvid", "admitted", "untagged", "forbidden"} & patch.keys():
                cfg.check_port(pid, cfg.ports[pid])
            changed = {name for name in patch if getattr(cfg.ports[pid], name) != getattr(p, name)}
            if changed - ({"name", "alias", "link_notifications"} | lldp_fields):
                ps.add(pid)
        elif action == "port-bulk-edit":
            port_ids, base_patch = d["port_ids"], d["patch"]
            require(bool(port_ids), "Select at least one port", 422)
            bulk_lldp_fields = {"lldp_mode", "lldp_notification_enable", "lldp_port_id_subtype", "lldp_tx_tlvs"}
            allowed = {"admin_up", "mode", "shared_partner", "forced_down", "speed", "mtu", "pvid", "admitted", "untagged", "forbidden", "link_notifications", "authentication"} | bulk_lldp_fields
            require(not set(base_patch) - allowed, "Unsupported bulk port field", 422)
            require(bool(base_patch), "Choose at least one setting to update", 422)
            seen = []
            for pid in port_ids:
                if pid not in seen:
                    seen.append(pid)
            for pid in seen:
                p = get(cfg.ports, pid)
                patch = dict(base_patch)
                if isinstance(patch.get("lldp_tx_tlvs"), dict):
                    if any(v is None for v in patch["lldp_tx_tlvs"].values()):
                        configuration_error("LLDP TLV transmit flags must be boolean values")
                    patch["lldp_tx_tlvs"] = {**p.lldp_tx_tlvs.model_dump(), **patch["lldp_tx_tlvs"]}
                if patch.get("mode") == "shared" and p.mode != "shared":
                    patch["shared_partner"] = True
                if patch.get("mode") == "direct":
                    require(len(s.attached(pid)) <= 1, f"Disconnect extra endpoints on {p.name} before selecting direct mode")
                if "pvid" in patch and patch["pvid"] != p.pvid and "untagged" not in patch:
                    patch["untagged"] = sorted((set(p.untagged) - {p.pvid}) | {patch["pvid"]})
                cfg.ports[pid] = Port.model_validate({**p.model_dump(), **patch})
                if {"pvid", "admitted", "untagged", "forbidden"} & patch.keys():
                    cfg.check_port(pid, cfg.ports[pid])
                changed = {name for name in patch if getattr(cfg.ports[pid], name) != getattr(p, name)}
                if changed - ({"link_notifications"} | bulk_lldp_fields):
                    ps.add(pid)
            return {"updated": len(seen), "port_ids": seen}
        elif action == "vlan-create":
            v = Vlan.model_validate({"fdb_id": 1000+d["vid"], **d})
            require(v.vid not in cfg.vlans, "VLAN already exists")
            if any(existing.fdb_id == v.fdb_id for existing in cfg.vlans.values()):
                configuration_error("FDB IDs must be distinct")
            cfg.vlans[v.vid] = v
            cfg.check_vlan_ips()
            # Re-creation invalidates explicit jobs that captured the absent VLAN.
            es.update(e.id for e in cfg.endpoints.values() if any(x.tag == v.vid for x in e.sources))
            return {"vid": v.vid}
        elif action in ("vlan-edit", "vlan-delete"):
            vid = d["vid"]
            v = get(cfg.vlans, vid)
            if action == "vlan-edit":
                updates = {}
                if d.get("name") is not None:
                    updates["name"] = d["name"]
                if "svi_ip" in d:
                    updates["svi_ip"] = d["svi_ip"]
                cfg.vlans[vid] = Vlan.model_validate({**v.model_dump(), **updates})
                cfg.check_vlan_ips()
            else:
                require(vid != 1, "VLAN 1 cannot be deleted")
                del cfg.vlans[vid]
                s.vlan_deletes += 1
                for sid_arp, entry in list(cfg.static_arp.items()):
                    if entry.vid == vid:
                        del cfg.static_arp[sid_arp]
                for akey, arow in list(s.arp.items()):
                    if arow["vid"] == vid:
                        del s.arp[akey]
                for pid, p in cfg.ports.items():
                    if any(vid in getattr(p, field) for field in ("admitted", "untagged", "forbidden")) or p.pvid == vid:
                        native = vid in p.untagged
                        for field in ("admitted", "untagged", "forbidden"):
                            setattr(p, field, [x for x in getattr(p, field) if x != vid])
                        if p.pvid == vid:
                            p.pvid = 1
                            p.admitted = sorted(set(p.admitted + [1]))
                            if native:
                                p.untagged = sorted(set(p.untagged + [1]))
                        cfg.check_port(pid, p)
                        ps.add(pid)
                if cfg.switch.legacy_vlan == vid:
                    cfg.switch.legacy_vlan = 1
                es.update(e.id for e in cfg.endpoints.values() if any(x.tag == vid for x in e.sources))
        elif action == "switch-edit":
            require(not set(d) - {"name", "description", "contact", "location", "identity", "base_mac", "management_ip", "lldp_enabled", "legacy_vlan", "aging_seconds", "arp_aging_seconds", "fdb_limit", "endpoint_limit", "source_limit", "queue_limit"}, "Unsupported switch field", 422)
            previous_age = cfg.switch.aging_seconds
            previous_arp_age = cfg.switch.arp_aging_seconds
            cfg.switch = type(cfg.switch).model_validate({**cfg.switch.model_dump(), **d})
            if "legacy_vlan" in d and cfg.switch.legacy_vlan not in cfg.vlans:
                configuration_error("VLAN 1 and the legacy VLAN must exist")
            if {"management_ip", "legacy_vlan"} & d.keys():
                cfg.check_vlan_ips()
            if "endpoint_limit" in d:
                self.check_endpoint_capacity(cfg)
            if "source_limit" in d:
                self.check_source_capacity(cfg)
            if previous_age != cfg.switch.aging_seconds:
                for row in s.fdb.values():
                    row["expires_at_ms"] = row["last_seen_ms"] + cfg.switch.aging_seconds*1000
                s.expire()
            if previous_arp_age != cfg.switch.arp_aging_seconds:
                for row in s.arp.values():
                    row["expires_at_ms"] = row["last_seen_ms"] + cfg.switch.arp_aging_seconds*1000
                s.expire()
        elif action == "arp-clear":
            pid, vid = d.get("port_id"), d.get("vid")
            if pid is not None:
                get(cfg.ports, pid)
            if vid is not None:
                get(cfg.vlans, vid)
            for k, r in list(s.arp.items()):
                if (pid is None or r["port_id"] == pid) and (vid is None or r["vid"] == vid):
                    del s.arp[k]
            s.event("arp-clear", port_id=pid, vid=vid)
        elif action == "arp-static-save":
            previous = cfg.static_arp.get(d.get("id")) if d.get("id") else None
            entry = StaticArpEntry.model_validate({**(previous.model_dump() if previous else {}), **d})
            if entry.id not in cfg.static_arp:
                require(len(cfg.static_arp) < 512, "Static ARP entry limit reached (512)", 429)
            port = get(cfg.ports, entry.port_id)
            get(cfg.vlans, entry.vid)
            require(entry.vid in port.admitted and entry.vid not in port.forbidden,
                    f"Port {port.name} does not admit VLAN {entry.vid}", 422)
            cfg.static_arp[entry.id] = entry
            cfg.check_static_arp_entries()
            s.arp.pop((entry.vid, entry.ip_address), None)
            s.event("arp-static-save", ip_address=entry.ip_address, mac=entry.mac, vid=entry.vid, port_id=entry.port_id)
            return {"id": entry.id}
        elif action == "arp-static-delete":
            entry = get(cfg.static_arp, d["id"])
            del cfg.static_arp[d["id"]]
            s.event("arp-static-delete", ip_address=entry.ip_address, mac=entry.mac, vid=entry.vid, port_id=entry.port_id)
            return {"id": d["id"]}
        elif action == "clear":
            pid, vid = d.get("port_id"), d.get("vid")
            if pid is not None:
                get(cfg.ports, pid)
            if vid is not None:
                get(cfg.vlans, vid)
            for k, r in list(s.fdb.items()):
                if (pid is None or r["port_id"] == pid) and (vid is None or r["vid"] == vid):
                    del s.fdb[k]
            # A token invalidates the entire affected endpoint, including captured late jobs.
            es.update(eid for eid, attached in cfg.attachments.items() if (pid is None or attached == pid) and
                      (vid is None or any((cfg.ports[attached].pvid if x.tag == "untagged" else x.tag) == vid for x in cfg.endpoints[eid].sources)))
            s.event("fdb-clear", port_id=pid, vid=vid)
        elif action in ("pause", "resume"):
            require(action != "resume" or not s.advance_operation or s.advance_operation["status"] != "waiting",
                    "An advance owns the timeline; complete or cancel it before resuming")
            cfg.paused = action == "pause"
            s.event(action)
        elif action == "advance":
            require(not s.advance_operation or s.advance_operation["status"] != "waiting",
                    "An advance already owns the timeline: " + (s.advance_operation["id"] if s.advance_operation else ""))
            require(d.get("automatic", False) or cfg.paused, "Pause the clock before manual advancement")
            require(type(d["duration_ms"]) is int and 0 < d["duration_ms"] <= 86400000, "Duration must be 1–86400000 ms", 422)
            start = s.sim_ms
            if not s.advance(d["duration_ms"], _emitted=_emitted):
                s.advance_operation = dict(id=uid(), epoch=s.epoch, status="waiting", start_ms=start,
                    target_ms=start + d["duration_ms"], reached_ms=s.sim_ms, waiting_reason="authentication")
                return {"advance": {k:v for k,v in s.advance_operation.items() if k != "epoch"}}
        elif action in ("advance-continue", "advance-cancel", "advance-fail"):
            operation = s.advance_operation
            require(operation is not None and operation["id"] == d["id"], "This advance is no longer current")
            if operation["status"] == "waiting":
                if action in ("advance-cancel", "advance-fail"):
                    operation.update(status="canceled" if action == "advance-cancel" else "failed-on-guard", waiting_reason=None)
                else:
                    require(operation["epoch"] == s.epoch == d["epoch"], "Advance belongs to an earlier simulation")
                    reached = s.advance(operation["target_ms"] - s.sim_ms, _emitted=_emitted)
                    operation.update(reached_ms=s.sim_ms, status="completed" if reached else "waiting",
                                     waiting_reason=None if reached else "authentication")
            return {"advance": {k:v for k,v in operation.items() if k != "epoch"}}
        elif action == "job":
            return {"accepted": s.observe(Job(**d))}
        elif action == "save-startup":
            s.event("configuration-saved")
        elif action == "reboot":
            require(cfg.switch.powered_on, "Switch is powered off; power it on instead of rebooting", 409)
            restored = compose_configuration(split_configuration(cfg)[0], s.startup)
            # Capture Stop/Off with the old session and target policy, then reset
            # against startup on the current physical lab. Reconciliation below
            # cancels revoked generations; it never restores old protocol queues.
            for key in list(s.radius_sessions):
                s.end_session(key, "management-reboot")
            s.queue_accounting(8, reason="management-reboot")
            self.check_endpoint_capacity(restored)
            self.check_source_capacity(restored)
            s.cfg = restored
            s.reset_operational(reboot=True, announce=False)
            s.event("boot")
        elif action == "shutdown":
            require(cfg.switch.powered_on, "Switch is already powered off", 409)
            for key in list(s.radius_sessions):
                s.end_session(key, "switch-shutdown")
            s.queue_accounting(8, reason="switch-shutdown")
            s.cancel_outbox("canceled-on-shutdown")
            if s.advance_operation and s.advance_operation["status"] == "waiting":
                s.advance_operation.update(status="interrupted-on-shutdown", waiting_reason=None)
            cfg.switch.powered_on = False
            s.epoch = uid()
            s.fdb.clear()
            s.arp.clear()
            s.comm_status.clear()
            s.jobs.clear()
            for key in list(s.radius_attempts):
                s.retire_authentication(key)
            s.radius_sessions.clear()
            s.radius_status.clear()
            s.renewal_budget.clear()
            s.pae.clear()
            s.last_auth_sessions.clear()
            s.activation = uid()
            s.stp_state = {}
            for pid, peer in list(s.link_peers.items()):
                if peer.get("lldp_neighbor") is not None:
                    s.link_peers[pid] = {**peer, "lldp_neighbor": None}
            s.learned_discards = 0
            s.counters = {pid: dict(in_octets=0, in_ucast=0, in_discards=0, out_octets=0, out_ucast=0,
                                    last_change=0, discontinuity=0) for pid in cfg.ports}
            s.egens = {eid: uid() for eid in cfg.endpoints}
            s.pgens = {pid: uid() for pid in cfg.ports}
            s.event("shutdown")
            return {"powered_on": False}
        elif action == "power-on":
            require(not cfg.switch.powered_on, "Switch is already powered on", 409)
            lab, _ = split_configuration(cfg)
            lab["switch"]["powered_on"] = True
            restored = compose_configuration(lab, s.startup)
            restored.switch.powered_on = True
            if "paused" in d and d["paused"] is not None:
                restored.paused = bool(d["paused"])
            self.check_endpoint_capacity(restored)
            self.check_source_capacity(restored)
            s.cfg = restored
            s.reset_operational(reboot=True, announce=False, sim_ms=int(d.get("sim_ms", 0)))
            s.event("power-on")
            return {"powered_on": True}
        elif action == "import":
            require(set(d) == {"schema_version", "ports", "vlans", "endpoints", "attachments", "paused", "lab_settings"} and d["schema_version"] == 1,
                    "Invalid lab schema; deployment settings cannot be imported", 422)
            require({"legacy_vlan", "aging_seconds"} <= set(d["lab_settings"]) <= {"legacy_vlan", "aging_seconds", "arp_aging_seconds"},
                    "Invalid lab settings", 422)
            # Same deployment: preserve all stable interface IDs and numeric assignments.
            require(set(d["ports"]) == set(cfg.ports), "Scenario must use this switch's fixed port inventory", 422)
            for pid, p in d["ports"].items():
                require(p["if_index"] == cfg.ports[pid].if_index and p["bridge_port"] == cfg.ports[pid].bridge_port,
                        "Scenario cannot change interface indexes", 422)
            imported = copy.deepcopy(d)
            for pid, fields in imported["ports"].items():
                require("authentication" not in fields, "Scenario cannot contain port authentication settings", 422)
                fields["authentication"] = cfg.ports[pid].authentication.model_dump()
            saved_profiles = {(eid, src.id): src.supplicant for eid, endpoint in cfg.endpoints.items() for src in endpoint.sources}
            for eid, endpoint in imported["endpoints"].items():
                for fields in endpoint["sources"]:
                    require("supplicant" not in fields, "Scenario cannot contain supplicant security settings", 422)
                    profile = saved_profiles.get((eid, fields["id"]))
                    fields["supplicant"] = profile.model_dump() if profile else None
            merged = {**cfg.model_dump(mode="json"), **{k: v for k, v in imported.items() if k not in ("lab_settings", "schema_version")}}
            merged["switch"].update(d["lab_settings"])
            s.cfg = Configuration.model_validate(merged)
            self.check_endpoint_capacity(s.cfg)
            self.check_source_capacity(s.cfg)
            s.reset_operational()
            s.event("scenario-import")
        elif action == "snmp-settings":
            cfg.snmp = SnmpSettings.model_validate({**cfg.snmp.model_dump(), **d})
            s.event("snmp-settings")
        elif action in ("credential-save", "group-save", "view-save", "target-save"):
            cls, collection = {"credential-save": (Credential, cfg.credentials), "group-save": (AccessGroup, cfg.groups), "view-save": (View, cfg.views), "target-save": (Target, cfg.targets)}[action]
            previous = collection.get(d.get("id"))
            fields = dict(d)
            if action == "target-save":
                inline = fields.pop("new_credential", None)
                require((fields.get("credential_id") is None) != (inline is None),
                        "Select an existing credential or create one, not both", 422)
                if inline is not None:
                    auth = CredentialAuth.model_validate(inline)
                    credential = merge_credential(cfg, None, auth.model_dump())
                    cfg.credentials[credential.id] = credential
                    cfg.check_snmp_limit("credentials")
                    cfg.check_credential(credential, unique=True)
                    fields["credential_id"] = credential.id
                    s.event("credential-save", resource_id=credential.id, resource_label=event_resource_label(credential))
            if action == "credential-save":
                obj = merge_credential(cfg, previous, fields)
                if obj.version == "3" and obj.group_id not in s.cfg.groups:
                    require(obj.group_id is None, "Unknown SNMPv3 group", 422)
            elif action == "group-save":
                obj = cls.model_validate(merge_policy(previous.model_dump() if previous else {}, fields))
            else:
                obj = cls.model_validate({**(previous.model_dump() if previous else {}), **fields})
            collection[obj.id] = obj
            family = {"credential-save": "credentials", "group-save": "groups", "view-save": "views", "target-save": "targets"}[action]
            cfg.check_snmp_limit(family)
            if action == "credential-save":
                cfg.check_credential(obj, unique=True)
            elif action == "group-save":
                cfg.check_policy(obj)
            elif action == "target-save":
                cfg.check_target(obj)
            s.event(action, resource_id=obj.id, resource_label=event_resource_label(obj))
            return {"id": obj.id, **({"credential_id": obj.credential_id} if action == "target-save" else {})}
        elif action in ("credential-delete", "group-delete", "view-delete", "target-delete"):
            collection = {"credential-delete": cfg.credentials, "group-delete": cfg.groups, "view-delete": cfg.views, "target-delete": cfg.targets}[action]
            previous = get(collection, d["id"])
            del collection[d["id"]]
            if action == "credential-delete":
                for target in cfg.targets.values():
                    if target.credential_id == d["id"]:
                        cfg.check_target(target)
            elif action == "group-delete":
                for credential in cfg.credentials.values():
                    if credential.version == "3" and credential.group_id == d["id"]:
                        cfg.check_credential(credential)
            elif action == "view-delete":
                for policy in [c for c in cfg.credentials.values() if c.version == "2c"] + list(cfg.groups.values()):
                    if d["id"] in (policy.polling.view_id, policy.writing.view_id):
                        cfg.check_policy(policy)
            s.event(action, resource_id=d["id"], resource_label=event_resource_label(previous))
        elif action == "coldStart":
            s.notify("coldStart")
        elif action == "test-notification":
            require(s.gate(), "SNMP disabled: configure identity and enable SNMP", 409)
            target = get(cfg.targets, d["target_id"])
            require(target.enabled and cfg.credentials[target.credential_id].enabled, "Notification target is disabled")
            event = s.event("coldStart", status="committed", test=True)
            require(len(s.outbox) < cfg.switch.queue_limit, "Notification queue is full", 429)
            s.outbox.append(dict(event=event, target_id=target.id, destination=event_resource_label(target)))
            s.event("notification", status="queued", target_id=target.id, notification_id=event["id"], destination=event_resource_label(target))
        elif action == "notification-result":
            if s.outbox and s.outbox[0]["event"]["id"] == d["notification_id"] and s.outbox[0]["target_id"] == d["target_id"]:
                item = s.outbox.pop(0)
                if "destination" in item:
                    d = {**d, "destination":item["destination"]}
            s.event("notification", **d)
        elif action == "sync-topology":
            new_peers = {}
            old_peers = s.link_peers
            boot_sync = bool(d.get("boot"))
            raw_peers = d.get("link_peers", {})
            def _notify_lldp_change(port_id: str) -> None:
                port_obj = cfg.ports.get(port_id)
                if boot_sync or port_obj is None or not port_obj.lldp_notification_enable:
                    return
                s.notify(
                    "lldpRemTablesChange",
                    enabled=True,
                    port_id=port_id,
                    inserts=s.lldp_stats["inserts"] % 2**32,
                    deletes=s.lldp_stats["deletes"] % 2**32,
                    drops=s.lldp_stats["drops"] % 2**32,
                    ageouts=s.lldp_stats["ageouts"] % 2**32,
                )

            def _same_msap(a: dict, b: dict) -> bool:
                if a["chassis_mac"] != b["chassis_mac"]:
                    return False
                if "port_id_hex" in a and "port_id_hex" in b:
                    return (
                        a.get("port_id_subtype_code", 5) == b.get("port_id_subtype_code", 5)
                        and a["port_id_hex"] == b["port_id_hex"]
                    )
                return a["port_name"] == b["port_name"]

            for pid, peer in raw_peers.items():
                if pid not in cfg.ports:
                    continue
                peer_copy = copy.deepcopy(peer)
                old_nb = old_peers.get(pid, {}).get("lldp_neighbor")
                new_nb = peer_copy.get("lldp_neighbor")
                if old_nb is None and new_nb is not None:
                    rem_idx = s.lldp_next_rem_index.get(pid, 1)
                    s.lldp_next_rem_index[pid] = rem_idx + 1
                    new_nb["rem_index"] = rem_idx
                    s.lldp_stats["inserts"] += 1
                    s.lldp_stats["last_change"] = 0 if boot_sync else s.uptime()
                    if not boot_sync:
                        s.event("lldp-neighbor-add", port_id=pid, remote_sys_name=new_nb["sys_name"], remote_port=new_nb["port_name"])
                        _notify_lldp_change(pid)
                elif old_nb is not None and new_nb is None:
                    s.lldp_stats["deletes"] += 1
                    s.lldp_stats["last_change"] = s.uptime()
                    if not boot_sync:
                        s.event("lldp-neighbor-remove", port_id=pid, remote_sys_name=old_nb["sys_name"], remote_port=old_nb["port_name"])
                        _notify_lldp_change(pid)
                elif old_nb is not None and new_nb is not None:
                    if _same_msap(old_nb, new_nb):
                        new_nb["rem_index"] = old_nb["rem_index"]
                        if new_nb != old_nb:
                            s.lldp_stats["last_change"] = s.uptime()
                    else:
                        s.lldp_stats["deletes"] += 1
                        rem_idx = s.lldp_next_rem_index.get(pid, 1)
                        s.lldp_next_rem_index[pid] = rem_idx + 1
                        new_nb["rem_index"] = rem_idx
                        s.lldp_stats["inserts"] += 1
                        s.lldp_stats["last_change"] = s.uptime()
                        if not boot_sync:
                            s.event("lldp-neighbor-remove", port_id=pid, remote_sys_name=old_nb["sys_name"], remote_port=old_nb["port_name"])
                            s.event("lldp-neighbor-add", port_id=pid, remote_sys_name=new_nb["sys_name"], remote_port=new_nb["port_name"])
                            _notify_lldp_change(pid)
                new_peers[pid] = peer_copy
            for pid, old_peer in old_peers.items():
                if pid not in new_peers and old_peer.get("lldp_neighbor") is not None:
                    old_nb = old_peer["lldp_neighbor"]
                    s.lldp_stats["deletes"] += 1
                    s.lldp_stats["last_change"] = s.uptime()
                    if not boot_sync and pid in cfg.ports:
                        s.event("lldp-neighbor-remove", port_id=pid, remote_sys_name=old_nb["sys_name"], remote_port=old_nb["port_name"])
                        _notify_lldp_change(pid)
            s.link_peers = new_peers
            if "stp" in d and d["stp"] is not None:
                prev_stp = s.stp_state
                top_changes = int(prev_stp.get("top_changes", 0))
                last_tc = int(prev_stp.get("last_topology_change", 0))
                stp_changed = False
                for pid in set(old_peers) | set(new_peers):
                    was_fwd = old_peers.get(pid, {}).get("stp_state") == "forwarding"
                    now_fwd = new_peers.get(pid, {}).get("stp_state") == "forwarding"
                    if was_fwd != now_fwd:
                        stp_changed = True
                        break
                if stp_changed and not boot_sync:
                    top_changes += 1
                    last_tc = s.uptime()
                s.stp_state = {
                    **d["stp"],
                    "top_changes": top_changes,
                    "last_topology_change": last_tc,
                }
            flush_ports = set(d.get("flush_ports", ()))
            flush_port_vlans = {pid: set(vids) for pid, vids in d.get("flush_port_vlans", {}).items()}
            if flush_ports or flush_port_vlans:
                for fkey, row in list(s.fdb.items()):
                    rpid = row["port_id"]
                    if rpid in flush_ports or row["vid"] in flush_port_vlans.get(rpid, ()):
                        del s.fdb[fkey]
                for akey, row in list(s.arp.items()):
                    rpid = row["port_id"]
                    if rpid in flush_ports or row["vid"] in flush_port_vlans.get(rpid, ()):
                        del s.arp[akey]
        elif action == "propagate-frames":
            count_traffic = bool(d.get("count_traffic", True))
            if count_traffic and cfg.switch.powered_on:
                for pid, octets in d.get("egress", ()):
                    if pid in s.counters:
                        s.counters[pid]["out_octets"] += octets
                        s.counters[pid]["out_ucast"] += 1
                for pid, octets in d.get("discards", ()):
                    if pid in s.counters:
                        s.counters[pid]["in_octets"] += octets
                        s.counters[pid]["in_discards"] += 1
            for frame_ms, pid, address, vid, octets in (d.get("arrivals", ()) if cfg.switch.powered_on else ()):
                port = cfg.ports.get(pid)
                if port is None or not s.up(pid):
                    continue
                ctr = s.counters[pid]
                if count_traffic:
                    ctr["in_octets"] += octets
                if vid not in cfg.vlans or vid not in port.admitted or vid in port.forbidden or port.authentication.control == "force-unauthorized":
                    if count_traffic:
                        ctr["in_discards"] += 1
                    continue
                if count_traffic:
                    ctr["in_ucast"] += 1
                expires_at = frame_ms + cfg.switch.aging_seconds * 1000
                if expires_at <= s.sim_ms:
                    continue
                key = (cfg.vlans[vid].fdb_id, address)
                old = s.fdb.get(key)
                if old is None and len(s.fdb) >= cfg.switch.fdb_limit:
                    s.learned_discards += 1
                    if s.learned_discards == 1:
                        s.event("learning-capacity", limit=cfg.switch.fdb_limit)
                    continue
                if old is not None and old["last_seen_ms"] > frame_ms:
                    continue
                s.fdb[key] = dict(fdb_id=key[0], mac=address, vid=vid, port_id=port.id,
                                  bridge_port=port.bridge_port, if_index=port.if_index,
                                  last_seen_ms=frame_ms, expires_at_ms=expires_at)
                if old is None or old["port_id"] != port.id:
                    s.event("mac-learn" if old is None else "mac-move", mac=address, vid=vid, port_id=port.id)
            static_arp_keys = {(e.vid, e.ip_address) for e in cfg.static_arp.values()}
            for frame_ms, pid, ip_address, address, vid in (d.get("arp_updates", ()) if cfg.switch.powered_on else ()):
                port = cfg.ports.get(pid)
                if port is None or not s.up(pid) or vid not in cfg.vlans:
                    continue
                akey = (vid, ip_address)
                if akey in static_arp_keys:
                    continue
                expires_at = frame_ms + cfg.switch.arp_aging_seconds * 1000
                if expires_at <= s.sim_ms:
                    continue
                old_arp = s.arp.get(akey)
                if old_arp is not None and old_arp["last_seen_ms"] > frame_ms:
                    continue
                s.arp[akey] = dict(
                    ip_address=ip_address,
                    mac=address,
                    vid=vid,
                    port_id=port.id,
                    bridge_port=port.bridge_port,
                    if_index=port.if_index,
                    last_seen_ms=frame_ms,
                    expires_at_ms=expires_at,
                )
                if old_arp is None or old_arp["mac"] != address or old_arp["port_id"] != port.id:
                    s.event("arp-learn", ip_address=ip_address, mac=address, vid=vid, port_id=port.id)
            for eid, sid, status_dict in d.get("comm_statuses", ()):
                ckey = (eid, sid)
                if status_dict is None:
                    s.comm_status.pop(ckey, None)
                else:
                    s.comm_status[ckey] = dict(status_dict)
        elif action == "sync-shared-library":
            cfg.endpoints = {k: Endpoint.model_validate(v) for k, v in d["endpoints"].items()}
            cfg.radius.materials = {k: RadiusMaterial.model_validate(v) for k, v in d["materials"].items()}
            cfg.radius.templates = {k: SupplicantTemplate.model_validate(v) for k, v in d["templates"].items()}
            if "certificate_authorities" in d:
                cfg.radius.certificate_authorities = {
                    k: CertificateAuthority.model_validate(v)
                    for k, v in d["certificate_authorities"].items()
                }
            for eid in list(cfg.attachments):
                if eid not in cfg.endpoints:
                    del cfg.attachments[eid]
                    es.add(eid)
            es.update(d.get("changed_endpoints", ()))
            ev = d.get("event")
            if isinstance(ev, dict) and ev.get("kind"):
                s.event(ev["kind"], **(ev.get("details") or {}))
            restart_info = d.get("restart_supplicant")
            if restart_info:
                r_eid, r_sid = restart_info
                pid = cfg.attachments.get(r_eid)
                ep = cfg.endpoints.get(r_eid)
                if pid is not None and ep is not None:
                    src = next((item for item in ep.sources if item.id == r_sid), None)
                    if src is not None:
                        key = (pid, src.mac)
                        session = s.session(*key)
                        target = (key[0], session.mac) if session is not None else key
                        s.retire_authentication(target)
                        s.end_session(target, "manual-restart")
                        s.radius_status.pop(target, None)
                        if s.authentication_context(*key) is not None:
                            s.begin_authentication(*key)
                        s.event("authentication-restart", port_id=key[0], mac=target[1])
        elif action == "switch-copy-settings":
            if d.get("snmp"):
                snmp_data = d["snmp_data"]
                cfg.views = {k: View.model_validate(v) for k, v in snmp_data["views"].items()}
                cfg.groups = {k: AccessGroup.model_validate(v) for k, v in snmp_data["groups"].items()}
                cfg.credentials = {
                    k: (Community if v["version"] == "2c" else UsmUser).model_validate(v)
                    for k, v in snmp_data["credentials"].items()
                }
                cfg.targets = {k: Target.model_validate(v) for k, v in snmp_data["targets"].items()}
                if snmp_data.get("sys_object_id"):
                    cfg.switch.identity.sys_object_id = snmp_data["sys_object_id"]
            if d.get("radius"):
                cfg.radius = RadiusSettings.model_validate(d["radius_data"])
            if d.get("vlans"):
                cfg.vlans = {int(k): Vlan.model_validate(v) for k, v in d["vlans_data"].items()}
                cfg.check_vlan_ips()
            s.event(
                "switch-copy-settings",
                source_switch_id=d["source_switch_id"],
                snmp=bool(d.get("snmp")),
                radius=bool(d.get("radius")),
                vlans=bool(d.get("vlans")),
            )
            return {
                "copied": {
                    "snmp": bool(d.get("snmp")),
                    "radius": bool(d.get("radius")),
                    "vlans": bool(d.get("vlans")),
                }
            }
        else:
            raise CommandError(404, "Unknown command")
