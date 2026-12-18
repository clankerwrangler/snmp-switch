"""Regression tests for SNMPv3 long-uptime resilience, RFC 3414 USM edge cases,
monotonic clocks/timers, reboot UDP rebinding, and performance invariants."""
import asyncio
import socket
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from pyasn1.codec.ber import decoder, encoder
from pysnmp.entity import config
from pysnmp.hlapi.v3arch.asyncio import (
    ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
    UsmUserData, get_cmd,
)
from pysnmp.proto import rfc1902 as a
from pysnmp.proto.api import v2c
from pysnmp.proto.mpmod.rfc3412 import SNMPv3Message, ScopedPDU
from pysnmp.proto.secmod.rfc3414.service import UsmSecurityParameters
from pysnmp.proto.secmod.rfc3826.priv.aes import Aes
from pysnmp.proto.secmod.rfc7860.auth.hmacsha2 import HmacSha2

from switchlab.engine import Engine
from switchlab.mib import Projection, oid
from switchlab.models import initial_configuration
from switchlab.snmp import SnmpAdapter, _ENGINE_TIME_MAX, _MonotonicAsyncioDispatcher
from switchlab.storage import Store
from test_wire import start


AUTH_KEY = "resilience-auth-pass"
PRIV_KEY = "resilience-priv-pass"
USER = "resilience-v3"


async def send_udp(port, payload, *, timeout=3.0):
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    class Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data, _addr):
            if not future.done():
                future.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(Proto, remote_addr=("127.0.0.1", port))
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(future, timeout)
    finally:
        transport.close()


def decode_v3(data):
    msg = decoder.decode(data, asn1Spec=SNMPv3Message())[0]
    usm = decoder.decode(msg["msgSecurityParameters"].asOctets(), asn1Spec=UsmSecurityParameters())[0]
    flags = msg["msgGlobalData"]["msgFlags"].asOctets()[0]
    out = dict(
        flags=flags,
        eid=bytes(usm["msgAuthoritativeEngineId"]),
        boots=int(usm["msgAuthoritativeEngineBoots"]),
        time=int(usm["msgAuthoritativeEngineTime"]),
        user=bytes(usm["msgUserName"]).decode(errors="replace"),
        pdu_choice=msg["msgData"].getName(),
    )
    if out["pdu_choice"] == "plaintext":
        pdu = msg["msgData"]["plaintext"]["data"].getComponent()
        out["pdu_type"] = type(pdu).__name__
        out["vbs"] = [(str(k), int(v) if isinstance(v, a.Integer32) else str(v))
                      for k, v in v2c.apiPDU.get_varbinds(pdu)]
    return out


def make_v3_packet(eid, boots, etime, user, flags_byte, auth_key=None, priv_key=None,
                   msg_id=100, target_oid=(1, 3, 6, 1, 2, 1, 1, 3, 0), encrypt_without_flag=False):
    pdu = v2c.GetRequestPDU()
    v2c.apiPDU.set_defaults(pdu)
    v2c.apiPDU.set_varbinds(pdu, [(target_oid, a.Null(""))])
    scope = ScopedPDU()
    scope["contextEngineId"] = eid
    scope["contextName"] = b""
    scope["data"].setComponentByType(pdu.tagSet, pdu)
    usm = UsmSecurityParameters()
    usm["msgAuthoritativeEngineId"] = eid
    usm["msgAuthoritativeEngineBoots"] = boots
    usm["msgAuthoritativeEngineTime"] = etime
    usm["msgUserName"] = user
    usm["msgAuthenticationParameters"] = b""
    usm["msgPrivacyParameters"] = b""
    msg = SNMPv3Message()
    msg["msgVersion"] = 3
    msg["msgGlobalData"]["msgID"] = msg_id
    msg["msgGlobalData"]["msgMaxSize"] = 65507
    msg["msgGlobalData"]["msgFlags"] = bytes([flags_byte])
    msg["msgGlobalData"]["msgSecurityModel"] = 3
    auth = HmacSha2(HmacSha2.SHA256_SERVICE_ID)
    priv = Aes()
    if (flags_byte & 2) or encrypt_without_flag:
        if priv_key is not None and eid:
            kp = priv.localize_key(
                HmacSha2.SHA256_SERVICE_ID,
                priv.hash_passphrase(HmacSha2.SHA256_SERVICE_ID, a.OctetString(priv_key)),
                a.OctetString(eid),
            )
            enc, salt = priv.encrypt_data(kp, (boots, etime, None), encoder.encode(scope))
            usm["msgPrivacyParameters"] = salt
            msg["msgData"]["encryptedPDU"] = enc
        else:
            usm["msgPrivacyParameters"] = b"\x00" * 8
            msg["msgData"]["encryptedPDU"] = b"\x00" * 32
    else:
        msg["msgData"]["plaintext"] = scope
    if flags_byte & 1:
        ka = auth.localize_key(auth.hash_passphrase(a.OctetString(auth_key)), a.OctetString(eid))
        usm["msgAuthenticationParameters"] = b"\x00" * auth.digest_length
        msg["msgSecurityParameters"] = encoder.encode(usm)
        return auth.authenticate_outgoing_message(ka, encoder.encode(msg))
    msg["msgSecurityParameters"] = encoder.encode(usm)
    return encoder.encode(msg)


async def _start_v3(engine, level="authPriv"):
    return await start(
        engine,
        version="3",
        username=USER,
        security_level=level,
        auth_protocol="sha256",
        priv_protocol="aes128",
        auth_key=AUTH_KEY if level != "noAuthNoPriv" else None,
        priv_key=PRIV_KEY if level == "authPriv" else None,
        community=None,
    )


async def test_monotonic_engine_time_ignores_wall_clock_steps(engine, monkeypatch):
    mono = [1000.0]
    wall = [1800000000.0]
    fake_time = SimpleNamespace(monotonic=lambda: mono[0], time=lambda: wall[0])
    monkeypatch.setattr("switchlab.snmp.time", fake_time)
    adapter, port = await _start_v3(engine, "authPriv")
    try:
        etime = adapter.snmp.get_mib_builder().import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineTime")[0]
        assert int(etime.syntax.clone()) == 0
        # Backward wall-clock step must never poison snmpEngineTime with raw Unix epoch.
        wall[0] -= 3600.0
        mono[0] += 25.0
        sampled = etime.syntax.clone()
        assert int(sampled) == 25
        # Cloning the returned value again must preserve 25, not re-subtract from epoch.
        assert int(sampled.clone()) == 25
        # Forward wall-clock jump >150s must not perturb monotonic snmpEngineTime.
        wall[0] += 7200.0
        mono[0] += 5.0
        assert int(etime.syntax.clone()) == 30
        # Live discovery report carries exact monotonic engine time.
        report = decode_v3(await send_udp(port, make_v3_packet(b"", 0, 0, b"", 0x04)))
        assert report["boots"] == adapter.boots and report["time"] == 30
    finally:
        adapter.close()


async def test_engine_time_rollover_increments_and_persists_boots(engine, monkeypatch):
    mono = [500.0]
    monkeypatch.setattr("switchlab.snmp.time", SimpleNamespace(monotonic=lambda: mono[0], time=time.time))
    adapter, _ = await _start_v3(engine, "authPriv")
    try:
        builder = adapter.snmp.get_mib_builder()
        boots, etime = builder.import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime")
        initial_boots = adapter.boots
        mono[0] += _ENGINE_TIME_MAX + 42
        assert int(etime.syntax.clone()) == 42
        assert adapter.boots == initial_boots + 1
        assert int(boots.syntax) == initial_boots + 1
        assert engine.store.get("engine_boots") == initial_boots + 1
        # Near max boots, rollover latches at (2147483647, 2147483647) per RFC 3414 §2.2.2.
        adapter.boots = _ENGINE_TIME_MAX - 1
        mono[0] += _ENGINE_TIME_MAX + 10
        assert int(etime.syntax.clone()) == _ENGINE_TIME_MAX
        assert adapter.boots == _ENGINE_TIME_MAX and int(boots.syntax) == _ENGINE_TIME_MAX
    finally:
        adapter.close()


async def test_authnopriv_out_of_window_resync_for_authpriv_user(engine, monkeypatch):
    mono = [100.0]
    monkeypatch.setattr("switchlab.snmp.time", SimpleNamespace(monotonic=lambda: mono[0], time=time.time))
    adapter, port = await _start_v3(engine, "authPriv")
    try:
        eid = adapter.engine_id
        # Advance engine uptime well beyond the 150s RFC 3414 window.
        mono[0] += 500.0

        # Out-of-window authNoPriv probes (including non-zero boots / stale time)
        # must authenticate and return usmStatsNotInTimeWindows with fresh clocks.
        for boots_sent, time_sent in [(0, 0), (adapter.boots, 0), (adapter.boots, 10), (adapter.boots + 5, 500)]:
            resp = decode_v3(await send_udp(
                port, make_v3_packet(eid, boots_sent, time_sent, USER.encode(), 0x05, auth_key=AUTH_KEY)
            ))
            assert resp["flags"] == 0x01
            assert resp["boots"] == adapter.boots and resp["time"] == 500
            assert resp["vbs"][0][0] == "1.3.6.1.6.3.15.1.1.2.0"  # usmStatsNotInTimeWindows

        # Bad auth digest on an out-of-window probe must return usmStatsWrongDigests, not leak time.
        bad = decode_v3(await send_udp(
            port, make_v3_packet(eid, adapter.boots, 10, USER.encode(), 0x05, auth_key="wrong-auth-pass")
        ))
        assert bad["flags"] == 0x00  # reportableFlag must NOT be set on ReportPDU
        assert bad["vbs"][0][0] == "1.3.6.1.6.3.15.1.1.5.0"  # usmStatsWrongDigests

        # Synchronized in-window authNoPriv downgrade attempt must STILL return usmStatsUnsupportedSecLevels.
        downgrade = decode_v3(await send_udp(
            port, make_v3_packet(eid, adapter.boots, 500, USER.encode(), 0x05, auth_key=AUTH_KEY)
        ))
        assert downgrade["vbs"][0][0] == "1.3.6.1.6.3.15.1.1.1.0"  # usmStatsUnsupportedSecLevels

        # Follow-up authPriv GET using synchronized clocks succeeds cleanly.
        ok = decode_v3(await send_udp(
            port, make_v3_packet(eid, adapter.boots, 500, USER.encode(), 0x07, auth_key=AUTH_KEY, priv_key=PRIV_KEY)
        ))
        assert ok["flags"] == 0x03 and ok["pdu_choice"] == "encryptedPDU"
        assert ok["boots"] == adapter.boots and ok["time"] == 500

        # No leaked MP or USM cache entries.
        assert not adapter.snmp.message_processing_subsystems[3]._cache._Cache__stateReferenceIndex
        assert adapter.snmp.security_models[3]._cache.is_empty()
    finally:
        adapter.close()


async def test_wrong_nonempty_engine_id_reports_unknown_engine_id(engine):
    adapter, port = await _start_v3(engine, "authPriv")
    try:
        stale_eid = bytes.fromhex("400102030405060708090a0b")
        assert stale_eid != adapter.engine_id
        for pkt in (
            make_v3_packet(stale_eid, 1, 50, USER.encode(), 0x07, auth_key=AUTH_KEY, priv_key=PRIV_KEY),
            make_v3_packet(stale_eid, 1, 50, USER.encode(), 0x04),
        ):
            resp = decode_v3(await send_udp(port, pkt))
            assert resp["flags"] == 0x00
            assert resp["eid"] == adapter.engine_id
            assert resp["boots"] == adapter.boots
            assert resp["vbs"][0][0] == "1.3.6.1.6.3.15.1.1.4.0"  # usmStatsUnknownEngineIDs
        assert not adapter.snmp.message_processing_subsystems[3]._cache._Cache__stateReferenceIndex
        assert adapter.snmp.security_models[3]._cache.is_empty()
    finally:
        adapter.close()


async def test_usm_error_paths_do_not_leak_security_cache(engine):
    adapter, port = await _start_v3(engine, "noAuthNoPriv")
    try:
        eid = adapter.engine_id
        # Encrypted discovery packet (empty engineID + encryptedPDU) triggers a no-oid
        # StatusInformation in PySNMP 7.1.29; cache must stay empty.
        try:
            await send_udp(port, make_v3_packet(b"", 0, 0, b"", 0x04, encrypt_without_flag=True), timeout=0.5)
        except asyncio.TimeoutError:
            pass
        assert adapter.snmp.security_models[3]._cache.is_empty()

        # Sending authNoPriv to a noAuthNoPriv user must return an unauthenticated
        # usmStatsUnsupportedSecLevels Report cleanly instead of crashing/dropping.
        resp = decode_v3(await send_udp(
            port, make_v3_packet(eid, adapter.boots, 0, USER.encode(), 0x05, auth_key="any-key-at-all")
        ))
        assert resp["flags"] == 0x00
        assert resp["vbs"][0][0] == "1.3.6.1.6.3.15.1.1.1.0"
        assert adapter.snmp.security_models[3]._cache.is_empty()
    finally:
        adapter.close()


async def test_monotonic_dispatcher_timer_survives_wall_clock_step_and_errors(monkeypatch):
    mono = [100.0]
    monkeypatch.setattr("switchlab.snmp.time", SimpleNamespace(monotonic=lambda: mono[0], time=time.time))
    dispatcher = _MonotonicAsyncioDispatcher()
    dispatcher.set_timer_resolution(0.02)
    ticks = []
    def flaky_callback(now):
        ticks.append(now)
        if len(ticks) == 1:
            raise RuntimeError("Synthetic timer error")
    dispatcher.register_timer_callback(flaky_callback, 0.02)
    task = asyncio.create_task(dispatcher.handle_timeout())
    try:
        deadline = time.monotonic() + 2.0
        while len(ticks) < 3 and time.monotonic() < deadline:
            mono[0] += 0.05
            await asyncio.sleep(0.02)
        assert len(ticks) >= 3
        assert not task.done()
    finally:
        task.cancel()
        await task


async def test_reboot_rebinds_udp_cleanly_even_with_buffered_packets(engine):
    adapter, port = await _start_v3(engine, "authPriv")
    try:
        await engine.execute("save-startup")
        manager = SnmpEngine()
        user = UsmUserData(
            USER, AUTH_KEY, PRIV_KEY,
            authProtocol=config.USM_AUTH_HMAC192_SHA256,
            privProtocol=config.USM_PRIV_CFB128_AES,
        )
        try:
            for expected_boots in range(adapter.boots + 1, adapter.boots + 5):
                # Inject a queued datagram into the asyncio transport buffer to
                # reproduce the deferred close / EADDRINUSE race fixed by abort()+wait.
                if hasattr(adapter.listener.transport, "_buffer"):
                    adapter.listener.transport._buffer.append((b"\x30\x00", ("127.0.0.1", 9)))
                await engine.execute("reboot")
                await adapter.reboot()
                assert adapter.listening and adapter.error is None
                assert adapter.boots == expected_boots
                target = await UdpTransportTarget.create(("127.0.0.1", port), timeout=2.0, retries=2)
                err, status, _, vbs = await get_cmd(
                    manager, user, target, ContextData(), ObjectType(ObjectIdentity("1.3.6.1.2.1.1.2.0"))
                )
                assert not err and not status, (err, status)
                assert str(vbs[0][1]) == "1.3.999.123"
        finally:
            manager.close_dispatcher()
    finally:
        adapter.close()


async def test_idle_automatic_advance_avoids_commits_and_projection_cache_tracks_uptime(monkeypatch):
    store = Store(":memory:", Fernet.generate_key())
    try:
        cfg = initial_configuration(4)
        cfg.paused = False
        eng = Engine(cfg, store)
        commits = []
        original_commit = store.commit
        def count_commit(*args, **kwargs):
            commits.append(kwargs.get("durable", True))
            return original_commit(*args, **kwargs)
        monkeypatch.setattr(store, "commit", count_commit)
        before_rev = eng.state.revision
        for _ in range(10):
            res = await eng.execute("advance", {"duration_ms": 100, "automatic": True})
            assert res["revision"] == before_rev
        assert eng.state.sim_ms == 1000
        assert commits == []

        # Cached Projection reuses loaded tables on the same state while sampling sysUpTime per PDU.
        clock = [eng.state.boot_start + 5.0]
        monkeypatch.setattr("switchlab.mib.time.monotonic", lambda: clock[0])
        adapter = SnmpAdapter(eng, store)
        p1 = adapter._projection(eng.state, ["1.3.6"])
        assert int(p1.get("1.3.6.1.2.1.1.3.0")[1]) == 500
        assert int(p1.get("1.3.6.1.2.1.2.2.1.1.101")[1]) == 101
        clock[0] += 3.0
        p2 = adapter._projection(eng.state, ["1.3.6"])
        assert p2._shared is p1._shared
        assert int(p2.get("1.3.6.1.2.1.1.3.0")[1]) == 800
        assert int(p1.get("1.3.6.1.2.1.1.3.0")[1]) == 500
    finally:
        store.close()


async def test_gate_close_releases_udp_port_synchronously_before_reconcile_returns(engine):
    adapter, port = await _start_v3(engine, "authPriv")
    try:
        closed_evt = adapter.listener._closed
        assert not closed_evt.is_set()
        await engine.execute("switch-edit", {"identity": {"sys_object_id": None}})
        await adapter.reconcile()
        assert not adapter.listening and closed_evt.is_set()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", port))
        await engine.execute("switch-edit", {"identity": {"sys_object_id": "1.3.999.123"}})
        await adapter.reconcile()
        assert adapter.listening and adapter.error is None
    finally:
        adapter.close()


async def test_listener_registers_callback_before_opening_server_socket(engine):
    from pysnmp.carrier.asyncio.dgram import udp

    await engine.execute("switch-edit", {"identity": {"sys_object_id": "1.3.999.123"}})
    await engine.execute("credential-save", {"label": "cb", "community": "cb-poll", "polling": {"enabled": True}})
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    await engine.execute("snmp-settings", {"enabled": True, "port": port})
    adapter = SnmpAdapter(engine, engine.store)
    callback_ready_at_open = []
    orig_open = udp.UdpTransport.open_server_mode

    def checked_open(self, iface=None, sock=None):
        callback_ready_at_open.append(self._callback_function is not None)
        return orig_open(self, iface, sock)

    try:
        with patch.object(udp.UdpTransport, "open_server_mode", checked_open):
            await adapter.reconcile()
        assert callback_ready_at_open == [True]
        assert adapter.listening and adapter.error is None
    finally:
        adapter.close()


async def test_dynamic_authorization_unbind_releases_udp_port_synchronously(engine):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    await engine.execute("dynamic-settings", {"enabled": True, "host": "127.0.0.1", "port": port})
    try:
        await engine.dynamic.reconcile()
        assert engine.dynamic.status()["ready"]
        await engine.execute("dynamic-settings", {"enabled": False})
        await engine.dynamic.reconcile()
        assert not engine.dynamic.status()["ready"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", port))
    finally:
        await engine.dynamic.close()
