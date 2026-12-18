"""PySNMP handles BER, USM cryptography and security clocks.

All operational reads use one immutable state and one current authorization
decision per PDU. Network dispatch never owns a second switch state.
"""
import asyncio
import contextlib
import ipaddress
import hashlib
import logging
import time
from dataclasses import dataclass

from pyasn1.codec.ber import encoder, decoder
from pyasn1.type import constraint

from pysnmp.carrier.asyncio.dgram import udp, udp6
from pysnmp.carrier.asyncio.dgram.base import DgramAsyncioProtocol
from pysnmp.carrier.asyncio.dispatch import AsyncioDispatcher
from pysnmp.entity import config, engine as snmp_engine
from pysnmp.entity.rfc3413 import cmdrsp, context, ntforg
from pysnmp.proto import errind, error as snmp_error, rfc1902 as a, rfc1905
from pysnmp.proto.api import v2c
from pysnmp.proto.secmod.rfc3414.auth import noauth
from pysnmp.proto.secmod.rfc3414.priv import nopriv
from pysnmp.smi.error import NoSuchInstanceError

from .common import listen_port
from .mib import Projection, oid, plan_set, SetError
from .models import incoming_policy
from .snmp_lifetime import InboundLifetime, UnsupportedLifetime, OwnershipError
from .storage import RollbackFailed, CommitUncertain


_ENGINE_TIME_MAX = 2147483647
_SECURITY_LEVELS = {"noAuthNoPriv": 1, "authNoPriv": 2, "authPriv": 3}


class _EngineTimeValue(a.Integer32):
    subtypeSpec = a.Integer32.subtypeSpec + constraint.ValueRangeConstraint(0, _ENGINE_TIME_MAX)


class _MonotonicEngineTime(_EngineTimeValue):
    """Monotonic snmpEngineTime immune to wall-clock steps with RFC 3414 §2.2.2 rollover."""

    def __init__(self, value=0, *, origin=None, on_rollover=None):
        super().__init__(value)
        self._origin = time.monotonic() if origin is None else origin
        self._on_rollover = on_rollover
        self._latched = False

    def current_seconds(self):
        if self._latched:
            return _ENGINE_TIME_MAX
        elapsed = int(time.monotonic() - self._origin)
        if elapsed < 0:
            elapsed = 0
        if elapsed >= _ENGINE_TIME_MAX:
            wraps = elapsed // _ENGINE_TIME_MAX
            if self._on_rollover is not None and self._on_rollover(wraps):
                self._origin += wraps * _ENGINE_TIME_MAX
                elapsed %= _ENGINE_TIME_MAX
            else:
                self._latched = True
                return _ENGINE_TIME_MAX
        return elapsed

    def clone(self, *args, **kwargs):
        if args or kwargs:
            return a.Integer32.clone(self, *args, **kwargs)
        # Plain constrained Integer32 prevents PySNMP double-clone epoch bugs.
        return _EngineTimeValue(self.current_seconds())


class _MonotonicAsyncioDispatcher(AsyncioDispatcher):
    """AsyncioDispatcher driven by time.monotonic() so wall-clock steps cannot stall timers."""

    async def handle_timeout(self):
        try:
            while True:
                await asyncio.sleep(self.get_timer_resolution())
                try:
                    self.handle_timer_tick(time.monotonic())
                except Exception:
                    logging.getLogger(__name__).exception("SNMP dispatcher timer tick failed")
        except asyncio.CancelledError:
            pass


def _manage_transport(transport):
    if not isinstance(transport, DgramAsyncioProtocol):
        return transport
    closed = asyncio.Event()
    closed.set()
    transport._closed = closed
    orig_made = transport.connection_made
    orig_lost = transport.connection_lost
    orig_close = transport.close_transport

    def connection_made(sock_transport):
        closed.clear()
        return orig_made(sock_transport)

    def connection_lost(exc):
        try:
            return orig_lost(exc)
        finally:
            closed.set()

    def close_transport():
        if transport._lport is not None and not transport._lport.done():
            transport._lport.cancel()
        if transport.transport is not None:
            # Drop pending outbound packets so the OS socket closes promptly on rebind/reboot.
            transport.transport.abort()
        return orig_close()

    transport.connection_made = connection_made
    transport.connection_lost = connection_lost
    transport.close_transport = close_transport
    return transport


def wire_name(identifier):
    return hashlib.sha256(identifier.encode()).hexdigest()[:28]


# AES-192/256 use PySNMP's Reeder/Cisco key extension, not its separately
# registered Blumenthal variants. MD5, SHA-1, and DES are legacy lab options.
AUTH_PROTOCOLS = {
    "md5": config.USM_AUTH_HMAC96_MD5,
    "sha1": config.USM_AUTH_HMAC96_SHA,
    "sha224": config.USM_AUTH_HMAC128_SHA224,
    "sha256": config.USM_AUTH_HMAC192_SHA256,
    "sha384": config.USM_AUTH_HMAC256_SHA384,
    "sha512": config.USM_AUTH_HMAC384_SHA512,
}
PRIV_PROTOCOLS = {
    "des": config.USM_PRIV_CBC56_DES,
    "aes128": config.USM_PRIV_CFB128_AES,
    "aes192": config.USM_PRIV_CFB192_AES,
    "aes256": config.USM_PRIV_CFB256_AES,
}


def response_budget(args, whole_message, credential):
    """Size a detached worst-case SET echo without consuming response state.

    Use the accepted request's digest length and the current privacy algorithm.
    Original community request IDs come from wire BER, not the callback ID.
    """
    # These pinned layout imports belong only to the guarded replacement SET path.
    from pysnmp.proto.mpmod.rfc3412 import ScopedPDU, SNMPv3Message
    from pysnmp.proto.secmod.rfc3414.service import UsmSecurityParameters

    snmp, model, security_model, name, level, ctx_engine, ctx_name, version, request, scoped_max, reference = args
    result = v2c.apiPDU.get_response(request)
    original = v2c.apiPDU.get_varbinds(request)
    v2c.apiPDU.set_varbinds(result, original)
    v2c.apiPDU.set_error_status(result, 18)
    v2c.apiPDU.set_error_index(result, len(original))
    local = int(snmp.get_mib_builder().import_symbols(
        "__SNMP-FRAMEWORK-MIB", "snmpEngineMaxMessageSize")[0].syntax)
    if int(model) == 1:
        message = decoder.decode(whole_message, asn1Spec=v2c.Message())[0]
        wire_id = v2c.apiPDU.get_request_id(v2c.apiMessage.get_pdu(message))
        v2c.apiPDU.set_request_id(result, wire_id)
        v2c.apiMessage.set_pdu(message, result)
        return len(encoder.encode(message)) <= local and len(encoder.encode(result)) <= int(scoped_max)
    incoming = decoder.decode(whole_message, asn1Spec=SNMPv3Message())[0]
    incoming_usm = decoder.decode(incoming["msgSecurityParameters"].asOctets(), asn1Spec=UsmSecurityParameters())[0]
    scope = ScopedPDU()
    scope["contextEngineId"], scope["contextName"] = ctx_engine, ctx_name
    scope["data"].setComponentByType(result.tagSet, result)
    scope_bytes = encoder.encode(scope)
    usm = UsmSecurityParameters()
    usm["msgAuthoritativeEngineId"] = snmp.snmpEngineID
    # Future clock ticks cannot increase these maximum legal INTEGER widths.
    usm["msgAuthoritativeEngineBoots"] = usm["msgAuthoritativeEngineTime"] = 2147483647
    usm["msgUserName"] = incoming_usm["msgUserName"]
    usm["msgAuthenticationParameters"] = bytes(len(incoming_usm["msgAuthenticationParameters"]))
    usm["msgPrivacyParameters"] = bytes(8 if int(level) == 3 else 0)
    message = SNMPv3Message()
    message["msgVersion"] = 3
    message["msgGlobalData"]["msgID"] = incoming["msgGlobalData"]["msgID"]
    message["msgGlobalData"]["msgMaxSize"] = local
    message["msgGlobalData"]["msgFlags"] = bytes([3 if int(level) == 3 else 1 if int(level) == 2 else 0])
    message["msgGlobalData"]["msgSecurityModel"] = 3
    message["msgSecurityParameters"] = encoder.encode(usm)
    if int(level) == 3:
        # Pinned DES adds 1..8 padding octets; AES CFB preserves length.
        length = len(scope_bytes)
        if credential.priv_protocol == "des":
            length += 8 - length % 8
        message["msgData"]["encryptedPDU"] = bytes(length)
    else:
        message["msgData"]["plaintext"] = scope
    maximum = min(local, int(incoming["msgGlobalData"]["msgMaxSize"]))
    return len(encoder.encode(message)) <= maximum and len(scope_bytes) <= int(scoped_max)


@dataclass(eq=False, repr=False)
class PendingSet:
    ticket: object
    args: tuple
    whole_message: bytes
    peer: object
    credential_id: str
    generation: str
    activation: str
    task: object = None


MAX_PENDING_SETS = 128


class Responder(cmdrsp.CommandResponderBase):
    SUPPORTED_PDU_TYPES = (v2c.GetRequestPDU.tagSet, v2c.GetNextRequestPDU.tagSet,
                           v2c.GetBulkRequestPDU.tagSet, v2c.SetRequestPDU.tagSet)

    def __init__(self, adapter, snmp, ctx):
        self.adapter = adapter
        super().__init__(snmp, ctx)

    def process_pdu(self, snmp, model, security_model, name, level, *rest):
        if rest[3].tagSet == v2c.SetRequestPDU.tagSet and self.adapter.inbound is not None:
            self.adapter.admit_set((snmp, model, security_model, name, level, *rest))
            return
        state = self.adapter.engine.state
        if not self.adapter.listening or not state.gate() or model not in (1, 3):
            return
        incoming = snmp.observer.get_execution_context("rfc3412.receiveMessage:request")
        peer = ipaddress.ip_address(incoming["transportAddress"][0].split("%")[0])
        cred, policy, poll_nets = self.adapter._lookup_polling(state.cfg, int(security_model), str(name))
        if policy is None or not policy.polling.enabled:
            return
        if poll_nets and not any(peer in net for net in poll_nets):
            return
        # USM has already accepted the actual protection profile. Only the
        # shared group's incoming minimum belongs to this authorization owner.
        if cred.version == "3" and int(level) < _SECURITY_LEVELS[policy.minimum_security_level]:
            return
        self.projection = self.adapter._projection(state, state.cfg.views[policy.polling.view_id].includes)
        self.limit = state.cfg.snmp.max_varbinds
        super().process_pdu(snmp, model, security_model, name, level, *rest)

    def handle_management_operation(self, snmp, reference, context_name, pdu):
        incoming = v2c.apiPDU.get_varbinds(pdu)
        if context_name:
            self.send_varbinds(snmp, reference, "authorizationError", 1, incoming)
            return
        if len(incoming) > self.limit:
            self.send_varbinds(snmp, reference, "tooBig", 0, [])
            return
        if pdu.tagSet == v2c.SetRequestPDU.tagSet:
            self.send_varbinds(snmp, reference, "notWritable", 1 if incoming else 0, incoming)
            return
        if pdu.tagSet == v2c.GetRequestPDU.tagSet:
            result = [self.projection.get(n) for n, _ in incoming]
        elif pdu.tagSet == v2c.GetNextRequestPDU.tagSet:
            result = [self.projection.next(n) for n, _ in incoming]
        else:
            nonrepeat = min(max(0, int(v2c.apiBulkPDU.get_non_repeaters(pdu))), len(incoming))
            repeats = max(0, int(v2c.apiBulkPDU.get_max_repetitions(pdu)))
            result = [self.projection.next(n) for n, _ in incoming[:nonrepeat]]
            pending = incoming[nonrepeat:]
            for _ in range(min(repeats, self.limit)):
                if not pending or len(result)+len(pending) > self.limit:
                    break
                pending = [self.projection.next(n) for n, _ in pending]
                result.extend(pending)
                if all(v.tagSet == rfc1905.endOfMibView.tagSet for _, v in pending):
                    break
        self.send_varbinds(snmp, reference, 0, 0, result)


class SnmpAdapter:
    def __init__(self, engine, store, *, io_lock=None, on_set_commit=None):
        self.engine, self.store = engine, store
        self.snmp = None
        self.listening = False
        self.error = None
        self.binding = None
        self.configured = {}
        self.target_config = {}
        self.send_transports = {}
        self.listener = None
        self.listener_domain = None
        self.cold_sent = False
        self.io_lock = io_lock if io_lock is not None else asyncio.Lock()
        self._on_set_commit = on_set_commit
        self.boots = None
        self.engine_id = None
        self.inbound = None
        self.pending_sets = {}
        self.set_error = None
        self._policy_cache_cfg = None
        self._policy_cache = {}
        self._projection_key = None
        self._projection_cfg = None
        self._projection_cache = {}

    def _policy_index(self, cfg):
        if cfg is self._policy_cache_cfg:
            return self._policy_cache
        index = {}
        for c in cfg.credentials.values():
            if not c.enabled:
                continue
            key = (2, wire_name(c.id)) if c.version == "2c" else (3, c.username)
            policy = incoming_policy(cfg, c)
            poll_nets = tuple(ipaddress.ip_network(n) for n in policy.polling.networks) if policy and policy.polling.networks else ()
            write_nets = tuple(ipaddress.ip_network(n) for n in policy.writing.networks) if policy and policy.writing.networks else ()
            index[key] = (c, policy, poll_nets, write_nets)
        self._policy_cache_cfg = cfg
        self._policy_cache = index
        return index

    def _lookup_polling(self, cfg, security_model, name):
        entry = self._policy_index(cfg).get((security_model, name))
        if entry is None:
            return None, None, ()
        return entry[0], entry[1], entry[2]

    def _projection(self, state, includes):
        cache_key = (state.revision, state.epoch, state.uptime_epoch)
        if cache_key != self._projection_key or state.cfg is not self._projection_cfg:
            self._projection_key = cache_key
            self._projection_cfg = state.cfg
            self._projection_cache = {}
        key = tuple(includes)
        shared = self._projection_cache.get(key)
        projection = Projection(state, includes, _shared=shared)
        if shared is None:
            self._projection_cache[key] = projection._shared
        return projection

    def status(self):
        c = self.engine.state.cfg
        policies = [incoming_policy(c, x) for x in c.credentials.values() if x.enabled]
        reading = any(p and p.polling.enabled for p in policies)
        writing = any(p and p.writing.enabled for p in policies)
        if not c.switch.powered_on:
            reason = "powered_off"
        elif not c.switch.identity.sys_object_id:
            reason = "identity_required"
        elif not c.snmp.enabled:
            reason = "disabled"
        elif self.error:
            reason = self.error
        elif not reading:
            reason = "credentials_required"
        else:
            reason = "ready" if self.listening else "initializing"
        fault = self.engine.storage_fault
        set_ready = bool(self.listening and writing and self.inbound and not self.inbound.error and not fault)
        if not self.engine.state.gate():
            writing_reason = "powered_off" if not c.switch.powered_on else ("identity_required" if not c.switch.identity.sys_object_id else "disabled")
        elif fault:
            writing_reason = fault
        elif self.set_error or (self.inbound and self.inbound.error):
            writing_reason = self.set_error or self.inbound.error
        elif not writing:
            writing_reason = "set_access_required"
        else:
            writing_reason = "ready" if set_ready else self.error or "initializing"
        return dict(ready=bool(self.listening and reading), reason=reason, listener_ready=self.listening,
                    writing_ready=set_ready, writing_reason=writing_reason,
                    notifications_ready=bool(self.snmp and self.engine.state.gate() and self.send_transports and not fault),
                    storage_status=self.engine.storage_status(),
                    engine_id=self.engine_id.hex() if self.engine_id else None, engine_boots=self.boots,
                    binding=(f"[{self.binding[0]}]:{self.binding[1]}" if ":" in self.binding[0] else f"{self.binding[0]}:{self.binding[1]}") if self.binding else None,
                    documentation_identity=c.switch.identity.sys_object_id == "1.3.6.1.4.1.32473.1")

    def _initialize(self):
        self.engine_id, self.boots = self.store.engine_boot()
        # Avoid PySNMP's optional temp-directory persistence; SQLite owns durability.
        self.snmp = snmp_engine.SnmpEngine(maxMessageSize=65507)
        try:
            self.inbound = InboundLifetime(self.snmp, lambda: (r.ticket for r in self.pending_sets.values()))
            self.set_error = None
        except UnsupportedLifetime:
            self.inbound = None
            self.set_error = "unsupported_pysnmp_lifetime"
        builder = self.snmp.get_mib_builder()
        engine_id, boots, engine_time = builder.import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID", "snmpEngineBoots", "snmpEngineTime"
        )
        engine_id.syntax = engine_id.syntax.clone(self.engine_id)
        boots.syntax = boots.syntax.clone(self.boots)
        def on_rollover(wraps):
            if self.engine.storage_fault or self.boots >= _ENGINE_TIME_MAX or self.boots + wraps >= _ENGINE_TIME_MAX:
                self.boots = _ENGINE_TIME_MAX
                boots.syntax = boots.syntax.clone(_ENGINE_TIME_MAX)
                return False
            try:
                self.engine_id, self.boots = self.store.engine_boot(wraps)
            except Exception:
                self.boots = _ENGINE_TIME_MAX
                boots.syntax = boots.syntax.clone(_ENGINE_TIME_MAX)
                return False
            boots.syntax = boots.syntax.clone(self.boots)
            return True
        engine_time.syntax = _MonotonicEngineTime(0, on_rollover=on_rollover)
        self.snmp.snmpEngineID = engine_id.syntax
        self._harden_usm()
        ctx = context.SnmpContext(self.snmp)
        self.responder = Responder(self, self.snmp, ctx)
        self.originator = ntforg.NotificationOriginator()

    def _harden_usm(self):
        """Fix RFC 3414 USM edge cases and cache leaks in pinned PySNMP 7.1.29."""
        from pysnmp.proto.secmod.rfc3414.service import UsmSecurityParameters

        usm = self.snmp.security_models[3]
        original_process = usm.process_incoming_message
        original_generate = usm.generate_response_message

        def hardened_process(snmp_eng, mp_model, max_msg_size, sec_params, sec_model, sec_level, whole_msg, msg):
            mib_builder = snmp_eng.get_mib_builder()
            local_eid = mib_builder.import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineID")[0].syntax
            max_scoped = int(max_msg_size) - len(sec_params) - 48
            decoded = None
            try:
                decoded, _ = decoder.decode(sec_params, asn1Spec=UsmSecurityParameters())
            except Exception:
                decoded = None

            if decoded is not None:
                msg_eid = decoded.getComponentByPosition(0)
                msg_boots = int(decoded.getComponentByPosition(1))
                msg_time = int(decoded.getComponentByPosition(2))
                msg_user = decoded.getComponentByPosition(3)
                msg_auth = decoded.getComponentByPosition(4)

                # RFC 3414 §3.2.3b: report usmStatsUnknownEngineIDs for ANY mismatched
                # authoritative engine ID so managers with stale cached IDs re-discover
                # instead of aborting on usmStatsUnknownUserNames.
                if msg_eid and msg_eid != local_eid:
                    unknown_eids = mib_builder.import_symbols("__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownEngineIDs")[0]
                    unknown_eids.syntax += 1
                    sec_ref = usm._cache.push(msgUserName=b"")
                    scoped_pdu_data = msg.getComponentByPosition(3)
                    scoped_pdu = scoped_pdu_data.getComponent() if scoped_pdu_data.getName() == "plaintext" else None
                    ctx_eid = scoped_pdu.getComponentByPosition(0) if scoped_pdu is not None else local_eid
                    ctx_name = scoped_pdu.getComponentByPosition(1) if scoped_pdu is not None else b""
                    raise snmp_error.StatusInformation(
                        errorIndication=errind.unknownEngineID,
                        oid=unknown_eids.name,
                        val=unknown_eids.syntax,
                        securityStateReference=sec_ref,
                        securityLevel=1,
                        contextEngineId=ctx_eid,
                        contextName=ctx_name,
                        **({"scopedPDU": scoped_pdu} if scoped_pdu is not None else {}),
                        maxSizeResponseScopedPDU=max_scoped,
                    )

                # RFC 3414 §4: allow authenticated authNoPriv time-sync probes for authPriv
                # users ONLY when the probe is outside the local ±150s / boots window.
                # In-window authNoPriv requests still fall through to stock USM and return
                # usmStatsUnsupportedSecLevels.
                if int(sec_level) == 2 and msg_eid == local_eid and msg_user and (msg_boots or msg_time):
                    local_boots_obj, local_time_obj = mib_builder.import_symbols(
                        "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime"
                    )
                    local_boots = int(local_boots_obj.syntax)
                    local_time = int(local_time_obj.syntax.clone())
                    out_of_window = (
                        local_boots == _ENGINE_TIME_MAX
                        or local_boots != msg_boots
                        or abs(local_time - msg_time) > 150
                    )
                    if out_of_window:
                        try:
                            info = usm._SnmpUSMSecurityModel__get_user_info(
                                snmp_eng.message_dispatcher.mib_instrum_controller,
                                msg_eid,
                                msg_user,
                            )
                        except NoSuchInstanceError:
                            info = None
                        if info is not None:
                            _, u_sec_name, u_auth_proto, u_auth_key, u_priv_proto, u_priv_key = info
                            if u_auth_proto != noauth.NoAuth.SERVICE_ID and u_priv_proto != nopriv.NoPriv.SERVICE_ID:
                                auth_handler = usm.AUTH_SERVICES.get(u_auth_proto)
                                if auth_handler is not None:
                                    sec_ref = usm._cache.push(
                                        msgUserName=msg_user,
                                        usmUserSecurityName=u_sec_name,
                                        usmUserAuthProtocol=u_auth_proto,
                                        usmUserAuthKeyLocalized=u_auth_key,
                                        usmUserPrivProtocol=u_priv_proto,
                                        usmUserPrivKeyLocalized=u_priv_key,
                                    )
                                    try:
                                        auth_handler.authenticate_incoming_message(u_auth_key, msg_auth, whole_msg)
                                    except snmp_error.StatusInformation:
                                        wrong = mib_builder.import_symbols("__SNMP-USER-BASED-SM-MIB", "usmStatsWrongDigests")[0]
                                        wrong.syntax += 1
                                        raise snmp_error.StatusInformation(
                                            errorIndication=errind.authenticationFailure,
                                            oid=wrong.name,
                                            val=wrong.syntax,
                                            securityStateReference=sec_ref,
                                            securityLevel=1,
                                            contextEngineId=local_eid,
                                            contextName=b"",
                                            msgUserName=msg_user,
                                            maxSizeResponseScopedPDU=max_scoped,
                                        )
                                    not_in_win = mib_builder.import_symbols("__SNMP-USER-BASED-SM-MIB", "usmStatsNotInTimeWindows")[0]
                                    not_in_win.syntax += 1
                                    raise snmp_error.StatusInformation(
                                        errorIndication=errind.notInTimeWindow,
                                        oid=not_in_win.name,
                                        val=not_in_win.syntax,
                                        securityStateReference=sec_ref,
                                        securityLevel=2,
                                        contextEngineId=local_eid,
                                        contextName=b"",
                                        msgUserName=msg_user,
                                        maxSizeResponseScopedPDU=max_scoped,
                                    )

            before_refs = set(usm._cache._Cache__cache_entries)
            try:
                return original_process(snmp_eng, mp_model, max_msg_size, sec_params, sec_model, sec_level, whole_msg, msg)
            except snmp_error.StatusInformation as exc:
                # Release orphaned USM security-state entries on error paths without a Report OID.
                if "oid" not in exc:
                    for leaked in tuple(set(usm._cache._Cache__cache_entries) - before_refs):
                        usm.release_state_information(leaked)
                elif exc.get("errorIndication") == errind.unsupportedSecurityLevel and int(exc.get("securityLevel", 1)) > 1:
                    # A noAuthNoPriv user cannot authenticate a Report; downgrade to noAuthNoPriv.
                    entry = usm._cache._Cache__cache_entries.get(exc.get("securityStateReference"))
                    if entry is not None and entry.get("usmUserAuthProtocol") == noauth.NoAuth.SERVICE_ID:
                        raise snmp_error.StatusInformation(
                            errorIndication=exc["errorIndication"],
                            oid=exc["oid"],
                            val=exc["val"],
                            securityStateReference=exc["securityStateReference"],
                            securityLevel=1,
                            contextEngineId=exc["contextEngineId"],
                            contextName=exc["contextName"],
                            msgUserName=exc["msgUserName"],
                            maxSizeResponseScopedPDU=exc["maxSizeResponseScopedPDU"],
                        ) from None
                raise

        def hardened_generate(snmp_eng, mp_model, global_data, max_msg_size, sec_model, sec_eid, sec_name, sec_level, scoped_pdu, sec_ref, ctx):
            sec_params, whole = original_generate(
                snmp_eng, mp_model, global_data, max_msg_size, sec_model, sec_eid, sec_name, sec_level, scoped_pdu, sec_ref, ctx
            )
            # RFC 3412 §7.1.7d: Report PDUs must not set the reportable bit (0x04).
            if ctx in (errind.authenticationFailure, errind.unknownSecurityName, errind.decryptionError):
                header_data = global_data.getComponentByPosition(1)
                if header_data.getComponentByPosition(2).asOctets() == b"\x04":
                    header_data.setComponentByPosition(
                        2, a.OctetString(b"\x00"),
                        verifyConstraints=False, matchTags=False, matchConstraints=False,
                    )
                    whole = encoder.encode(global_data)
            return sec_params, whole

        usm.process_incoming_message = hardened_process
        usm.generate_response_message = hardened_generate

    def _ensure_dispatcher(self):
        if self.snmp.transport_dispatcher is None:
            self.snmp.register_transport_dispatcher(_MonotonicAsyncioDispatcher())
            self.snmp.set_user_context(automaticTransportDispatcher=0)

    async def reconcile(self):
        async with self.io_lock:
            await self._reconcile()

    async def _reconcile(self):
        self._retire_stale_sets()
        if self.engine.storage_fault:
            return  # Keep existing read registrations/listener; no writes or sends.
        s = self.engine.state
        if not s.gate():
            await self._unbind_async()
            self._close_senders()
            return
        if self.snmp is None:
            self._initialize()
        self.error = None
        current = {k: v.model_dump() for k, v in s.cfg.credentials.items() if v.enabled}
        if current != self.configured:
            self._close_senders()
            for k, c in self.configured.items():
                config.delete_vacm_user(self.snmp, 2 if c["version"] == "2c" else 3,
                    wire_name(k) if c["version"] == "2c" else c["username"], c["security_level"], notifySubTree=(1,))
                if c["version"] == "2c":
                    config.delete_v1_system(self.snmp, wire_name(k))
                else:
                    config.delete_v3_user(self.snmp, c["username"])
            for k, c in current.items():
                if c["version"] == "2c":
                    config.add_v1_system(self.snmp, wire_name(k), c["community"], securityName=wire_name(k))
                else:
                    config.add_v3_user(self.snmp, c["username"],
                        authProtocol=AUTH_PROTOCOLS[c["auth_protocol"]] if c["security_level"] != "noAuthNoPriv" else config.USM_AUTH_NONE,
                        authKey=c["auth_key"] if c["security_level"] != "noAuthNoPriv" else None,
                        privProtocol=PRIV_PROTOCOLS[c["priv_protocol"]] if c["security_level"] == "authPriv" else config.USM_PRIV_NONE,
                        privKey=c["priv_key"] if c["security_level"] == "authPriv" else None)
                config.add_vacm_user(self.snmp, 2 if c["version"] == "2c" else 3,
                        wire_name(k) if c["version"] == "2c" else c["username"], c["security_level"], notifySubTree=(1,))
            self.configured = current
        binding = (s.cfg.snmp.host, listen_port("snmp", s.cfg.snmp.port))
        policies = [incoming_policy(s.cfg, c) for c in s.cfg.credentials.values() if c.enabled]
        incoming = any(p and (p.polling.enabled or
                       (p.writing.enabled and self.inbound is not None and not self.inbound.error)) for p in policies)
        if not incoming:
            await self._unbind_async()
        elif not self.listening or self.binding != binding:
            await self._unbind_async()
            module = udp6 if ":" in binding[0] else udp
            domain = module.DOMAIN_NAME
            transport = _manage_transport(module.Udp6Transport() if module is udp6 else module.UdpTransport())
            registered = False
            try:
                self._ensure_dispatcher()
                config.add_transport(self.snmp, domain, transport)
                registered = True
                transport.open_server_mode(binding)
                # Pinned PySNMP transport exposes completion of its asyncio bind task.
                await transport._lport
                self.listener, self.listener_domain = transport, domain
                self.listening, self.binding = True, binding
            except BaseException as exc:
                if registered:
                    config.delete_transport(self.snmp, domain)
                transport.close_transport()
                if not isinstance(exc, Exception):
                    raise
                self.error = "listener_bind_failed"
        targets = {k: t.model_dump() for k, t in s.cfg.targets.items() if t.enabled and s.cfg.credentials[t.credential_id].enabled}
        if targets != self.target_config:
            self._close_senders()
        for index, (tid, t) in enumerate(targets.items(), 1):
            if tid in self.send_transports:
                continue
            c = s.cfg.credentials[t["credential_id"]]
            module = udp6 if ":" in t["address"] else udp
            domain = module.DOMAIN_NAME + (100, index)
            transport = _manage_transport(module.Udp6Transport() if module is udp6 else module.UdpTransport())
            registered = False
            try:
                source_ip = t["source_address"]
                if not source_ip:
                    try:
                        host_addr = ipaddress.ip_address(s.cfg.snmp.host)
                        dest_addr = ipaddress.ip_address(t["address"])
                        if (not host_addr.is_unspecified and host_addr.version == dest_addr.version
                                and host_addr.is_loopback == dest_addr.is_loopback):
                            source_ip = str(host_addr)
                    except ValueError:
                        source_ip = None
                self._ensure_dispatcher()
                config.add_transport(self.snmp, domain, transport)
                registered = True
                transport.open_client_mode((source_ip or ("::" if module is udp6 else "0.0.0.0"), 0))
                await transport._lport
                config.add_target_parameters(self.snmp, wire_name(tid), wire_name(c.id) if c.version == "2c" else c.username,
                                             c.security_level, mpModel=1 if c.version == "2c" else 3)
                config.add_target_address(self.snmp, wire_name(tid), domain, (t["address"], t["port"]), wire_name(tid), tagList=wire_name(tid))
                config.add_notification_target(self.snmp, wire_name(tid), wire_name(tid), wire_name(tid), "trap")
                self.send_transports[tid] = (domain, transport)
            except BaseException as exc:
                if registered:
                    config.delete_transport(self.snmp, domain)
                transport.close_transport()
                if not isinstance(exc, Exception):
                    raise
                self.error = "notification_configuration_failed"
        self.target_config = targets
        if not self.cold_sent and (self.listening or self.send_transports):
            self.cold_sent = True
            await self.engine.execute("coldStart")

    def _set_credential(self, args, peer, credential_id=None):
        snmp, model, security_model, name, level = args[:5]
        state = self.engine.state
        if (self.engine.storage_fault or snmp is not self.snmp or not self.listening or not state.gate() or
                (int(model), int(security_model)) not in ((1, 2), (3, 3))):
            return None
        entry = self._policy_index(state.cfg).get((int(security_model), str(name)))
        if entry is None:
            return None
        credential, policy, _, write_nets = entry
        if credential_id is not None and credential.id != credential_id:
            return None
        # The incoming authentication must still be the installed registration,
        # not a newly edited credential that reuses its security name.
        if self.configured.get(credential.id) != credential.model_dump():
            return None
        if policy is not None:
            if credential.version == "3" and int(level) < _SECURITY_LEVELS[policy.minimum_security_level]:
                return None
            if write_nets and not any(peer in net for net in write_nets):
                return None
        return credential

    def _current_set(self, request):
        state = self.engine.state
        if (request.activation != state.activation or
                request.generation != state.credential_generations.get(request.credential_id)):
            return None
        return self._set_credential(request.args, request.peer, request.credential_id)

    def _cancel_set(self, request, reason):
        owner = request.ticket.owner
        if owner:
            owner.discard(request.ticket, reason)
        if request.task and not request.task.done():
            request.task.cancel()

    def _cancel_sets(self, reason):
        for request in tuple(self.pending_sets.values()):
            self._cancel_set(request, reason)

    def _retire_stale_sets(self):
        for request in tuple(self.pending_sets.values()):
            if not self._current_set(request):
                self._cancel_set(request, "revoked")

    def admit_set(self, args):
        owner = self.inbound
        if owner is None:
            return
        try:
            ticket = owner.capture(int(args[1]), args[-1])
        except OwnershipError:
            self.set_error = "inbound_response_ownership_lost"
            return
        if not owner.ready(ticket):
            return
        if owner.error:
            owner.discard(ticket, "ownership_error")
            return
        incoming = args[0].observer.get_execution_context("rfc3412.receiveMessage:request")
        try:
            peer = ipaddress.ip_address(incoming["transportAddress"][0].split("%")[0])
        except ValueError:
            owner.discard(ticket, "invalid_peer")
            return
        credential = self._set_credential(args, peer)
        if credential is None:
            owner.discard(ticket, "unauthorized_identity")
            return
        if len(self.pending_sets) >= MAX_PENDING_SETS:
            owner.discard(ticket, "overload")
            return
        state = self.engine.state
        request = PendingSet(ticket, args, bytes(incoming["wholeMsg"]), peer, credential.id,
                             state.credential_generations[credential.id], state.activation)
        self.pending_sets[ticket] = request
        request.task = asyncio.create_task(self._run_set(request))
        request.task.add_done_callback(lambda task: self._set_done(request, task))

    def _set_done(self, request, task):
        self.pending_sets.pop(request.ticket, None)
        if not task.cancelled() and task.exception() is not None:
            self.set_error = "set_processing_failed"
        request.args, request.whole_message, request.task = (), b"", None

    def _send_set(self, request, status, index, empty=False, information=None):
        args = request.args
        response = v2c.apiPDU.get_response(args[8])
        v2c.apiPDU.set_error_status(response, status)
        v2c.apiPDU.set_error_index(response, index)
        v2c.apiPDU.set_varbinds(response, [] if empty else v2c.apiPDU.get_varbinds(args[8]))
        # A REPORT is generated from the confirmed request, not a Response-PDU;
        # passing an unconfirmed response would trigger PySNMP's loop protection.
        outgoing = args[8] if information else response
        args[0].message_dispatcher.return_response_pdu(*args[:8], outgoing, *args[9:], information or {})

    async def _run_set(self, request):
        owner = request.ticket.owner
        if owner is None:
            return  # Expiry can retire the ticket before this task first runs.
        committed = False
        try:
            async with self.io_lock:
                async with self.engine.lock:
                    credential = self._current_set(request)
                    if credential is None or not owner.ready(request.ticket):
                        return
                    policy = incoming_policy(self.engine.state.cfg, credential)
                    bindings = v2c.apiPDU.get_varbinds(request.args[8])
                    plan, information = None, None
                    status, index, empty = 0, 0, False
                    # Context errors use the protocol counter/report path, not a
                    # normal write-view authorization response.
                    if request.args[6]:
                        counter = self.snmp.get_mib_builder().import_symbols(
                            "__SNMP-TARGET-MIB", "snmpUnknownContexts")[0]
                        counter.syntax += 1
                        information = {"oid": counter.name, "val": counter.syntax}
                        status = "genErr"
                    elif (len(bindings) > self.engine.state.cfg.snmp.max_varbinds or
                          not response_budget(request.args, request.whole_message, credential)):
                        status, empty = "tooBig", True
                    elif policy is None or not policy.writing.enabled or policy.writing.view_id not in self.engine.state.cfg.views:
                        status = "authorizationError"
                    else:
                        try:
                            plan = plan_set(self.engine.state.cfg, bindings,
                                self.engine.state.cfg.views[policy.writing.view_id].includes)
                        except SetError as failure:
                            status, index = failure.status, failure.index

                    def commit_and_respond():
                        nonlocal committed, status, index
                        if plan is not None and plan.changed:
                            try:
                                self.engine.commit_set_locked(plan)
                            except RollbackFailed:
                                status, index = "undoFailed", 0
                                self.set_error = "storage_rollback_failed"
                            except CommitUncertain:
                                self.set_error = "storage_commit_unknown"
                                raise
                            except Exception as failure:
                                if not getattr(failure, "switchlab_rolled_back", False):
                                    raise
                                status, index = "commitFailed", plan.first_effective
                            else:
                                committed = True
                        self._send_set(request, status, index, empty, information)

                    # Current identity/view/generation, size and final candidate
                    # are checked. No await can split claim/commit/send/finalize.
                    owner.complete(request.ticket, commit_and_respond)
                if committed and self._on_set_commit is not None:
                    await self._on_set_commit()
        except asyncio.CancelledError:
            raise
        except CommitUncertain:
            pass  # Diagnostic is explicit; neither rollback nor delivery is claimed.
        except Exception:
            self.set_error = "set_delivery_failed" if committed else "set_processing_failed"
        finally:
            owner.discard(request.ticket, "canceled_or_rejected")

    def _unbind(self):
        self._cancel_sets("listener_closed")
        self.listening = False
        if self.listener:
            config.delete_transport(self.snmp, self.listener_domain)
            self.listener.close_transport()
            self.listener = None
        self.binding = None

    async def _unbind_async(self):
        closed = getattr(self.listener, "_closed", None)
        self._unbind()
        if closed is not None and not closed.is_set():
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(closed.wait(), 1.0)

    def _close_senders(self):
        for tid, (domain, transport) in self.send_transports.items():
            config.delete_transport(self.snmp, domain)
            transport.close_transport()
            config.delete_target_address(self.snmp, wire_name(tid))
            config.delete_target_parameters(self.snmp, wire_name(tid))
            config.delete_notification_target(self.snmp, wire_name(tid), wire_name(tid))
        self.send_transports.clear()
        self.target_config = {}

    async def drain_one(self):
        async with self.io_lock:
            s = self.engine.state
            if self.engine.storage_fault or not s.gate() or not self.snmp or not s.outbox:
                return
            item = s.outbox[0]
            e, tid = item["event"], item["target_id"]
            status = "locally-failed"
            if tid in self.send_transports:
                if e["kind"] == "lldpRemTablesChange":
                    fields = [
                        (oid("1.3.6.1.2.1.1.3.0"), a.TimeTicks(e["uptime"])),
                        (oid("1.3.6.1.6.3.1.1.4.1.0"), a.ObjectIdentifier("1.0.8802.1.1.2.0.0.1")),
                        (oid("1.0.8802.1.1.2.1.2.2.0"), a.Gauge32(e["inserts"] % 2**32)),
                        (oid("1.0.8802.1.1.2.1.2.3.0"), a.Gauge32(e["deletes"] % 2**32)),
                        (oid("1.0.8802.1.1.2.1.2.4.0"), a.Gauge32(e["drops"] % 2**32)),
                        (oid("1.0.8802.1.1.2.1.2.5.0"), a.Gauge32(e["ageouts"] % 2**32)),
                    ]
                else:
                    fields = [(oid("1.3.6.1.2.1.1.3.0"), a.TimeTicks(e["uptime"])),
                              (oid("1.3.6.1.6.3.1.1.4.1.0"), a.ObjectIdentifier("1.3.6.1.6.3.1.1.5."+str({"coldStart":1,"linkDown":3,"linkUp":4}[e["kind"]])))]
                    if e["kind"] != "coldStart":
                        fields.extend([(oid("1.3.6.1.2.1.2.2.1.1")+(e["if_index"],), a.Integer32(e["if_index"])),
                            (oid("1.3.6.1.2.1.2.2.1.7")+(e["if_index"],), a.Integer32(e["admin"])),
                            (oid("1.3.6.1.2.1.2.2.1.8")+(e["if_index"],), a.Integer32(e["before"] if e["kind"] == "linkDown" else e["after"]))])
                try:
                    # Synchronous send into an already-bound UDP transport while io_lock
                    # is held. Clearing identity must acquire this same lock.
                    failures = []
                    handle = self.originator.send_varbinds(self.snmp, wire_name(tid), None, b"", fields,
                        cbFun=lambda eng, handle, error, *rest: failures.append(error) if error else None)
                    status = "sent" if handle is not None and not failures else "locally-failed"
                except Exception:
                    status = "locally-failed"
            await self.engine.execute("notification-result", dict(notification_id=e["id"], target_id=tid, status=status, attempted=True))

    async def _close_async(self):
        await self._unbind_async()
        self.close()

    async def reboot(self):
        async with self.io_lock:
            await self._close_async()
            self.cold_sent = False
            self.configured = {}
            await self._reconcile()

    def close(self):
        self._cancel_sets("closed")
        if self.inbound:
            self.inbound.close()
        self._unbind()
        self._close_senders()
        if self.snmp:
            self.snmp.close_dispatcher()
            self.snmp = None
        self.inbound = None
        self._projection_key = None
        self._projection_cfg = None
        self._projection_cache = {}
