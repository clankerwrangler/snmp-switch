"""Tests for non-destructive RADIUS attribute/VSA decoding and accept_non_rfc_attributes."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import socket
import struct
from types import SimpleNamespace

import pytest

from switchlab.engine import AccessSession, Engine
from switchlab.models import DynamicSender, RadiusServer, Vlan, initial_configuration
from switchlab.radius import (
    AccessResult,
    Authorization,
    DynamicListener,
    NasIdentity,
    RadiusError,
    _NativeDecoder,
    authorization,
    decode_radius_attributes,
    encode_attributes,
    mab_exchange,
    packet_attributes,
    plan_dynamic_request,
    resolve_nas_identity,
    safe_access_summary,
    verify_dynamic_request,
)
from test_radius_codec import SECRET as DAS_SECRET, signed_request

PEER = ("192.0.2.10", 1812)
SECRET = b"test-radius-secret"
MAC = "02:00:00:00:00:11"


def _u32(val: int) -> bytes:
    return struct.pack("!I", val)


def _vsa_tlv(vendor_id: int, *sub_attrs: tuple[int, bytes]) -> tuple[int, bytes]:
    body = bytearray(struct.pack("!I", vendor_id))
    for vtype, vdata in sub_attrs:
        body.extend(bytes((vtype, len(vdata) + 2)) + vdata)
    return (26, bytes(body))


def _vlan_triple(vid: int = 20, tag: int = 0) -> list[tuple[int, bytes]]:
    return [
        (64, bytes((tag, 0, 0, 13))),
        (65, bytes((tag, 0, 0, 6))),
        (81, bytes((tag,)) + str(vid).encode("ascii")),
    ]


def _sign_access_reply(request_packet: bytes, attrs: list[tuple[int, bytes]], code: int = 2, secret: bytes = SECRET) -> bytes:
    body = encode_attributes([*attrs, (80, bytes(16))])
    header = struct.pack("!BBH", code, request_packet[1], 20 + len(body))
    draft = header + request_packet[4:20] + body
    ma = hmac.digest(secret, draft, "md5")
    with_ma = draft[:-16] + ma
    resp_auth = hashlib.md5(with_ma + secret).digest()
    return with_ma[:4] + resp_auth + with_ma[20:]


def _sign_access_request(ident: int, attrs: list[tuple[int, bytes]], secret: bytes = SECRET) -> bytes:
    auth = bytes(range(16))
    body = encode_attributes([*attrs, (80, bytes(16))])
    draft = struct.pack("!BBH", 1, ident, 20 + len(body)) + auth + body
    ma = hmac.digest(secret, draft, "md5")
    return draft[:-16] + ma


def _slr1_frame(kind: int, seq: int, payload: bytes) -> bytes:
    return struct.pack("!4sBBHII", b"SLR1", kind, 0, 0, len(payload), seq) + payload


def _slr1_packet_payload(packet: bytes, remote_ip: str = "192.0.2.10", remote_port: int = 1812,
                         local_ip: str = "192.0.2.1", local_port: int = 40000,
                         req_auth: bytes | None = None) -> bytes:
    import ipaddress
    rem = ipaddress.IPv4Address(remote_ip).packed + bytes(12)
    loc = ipaddress.IPv4Address(local_ip).packed + bytes(12)
    auth = req_auth if req_auth is not None else packet[4:20]
    header = bytes((4, 0, 0, 0)) + struct.pack("!HH", remote_port, local_port) + rem + loc + auth + struct.pack("!II", len(packet), 0)
    return header + packet


def test_permissive_mode_accepts_controls_vsas_and_unknown_attrs_while_applying_vlan_and_timeout():
    cisco_vsa = _vsa_tlv(9, (1, b"ip:inacl#1=permit ip any any"), (2, b"GigabitEthernet1/0/1"))
    aruba_vsa = _vsa_tlv(14823, (1, b"corp-employee"), (2, _u32(20)))
    custom_tlv_vsa = _vsa_tlv(99999, (7, b"custom-policy"))
    raw_vsa = (26, struct.pack("!I", 55555) + b"non-rfc-raw-vsa-payload")
    short_vsa = (26, b"\xab\xcd")
    attrs = tuple(
        _vlan_triple(20)
        + [
            (27, _u32(3600)),
            (6, _u32(17)),
            (6, _u32(2)),
            (11, b"staff-acl"),
            (8, bytes((10, 20, 30, 40))),
            (18, b"Welcome aboard"),
            cisco_vsa,
            aruba_vsa,
            custom_tlv_vsa,
            raw_vsa,
            short_vsa,
            (200, b"vendor-experiment"),
            (241, b"\x01\x02\xff"),
        ]
    )
    port = SimpleNamespace(pvid=1, forbidden=())
    auth = authorization(AccessResult(2, attrs, PEER, bytes(16)), port, {1, 20})
    assert auth.vid == 20
    assert auth.source == "radius"
    assert auth.session_timeout == 3600

    # Still enforces malformed tunnel / invalid VLAN / forbidden VLAN / malformed Session-Timeout
    with pytest.raises(RadiusError, match="unusable_vlan"):
        authorization(AccessResult(2, attrs, PEER, bytes(16)), SimpleNamespace(pvid=1, forbidden=(20,)), {1, 20})
    with pytest.raises(RadiusError, match="invalid_session_control"):
        authorization(AccessResult(2, ((27, b"bad"),), PEER, bytes(16)), port, {1, 20})


def test_strict_mode_rejects_unsupported_control_vsa_and_unknown_attribute():
    port = SimpleNamespace(pvid=1, forbidden=())
    with pytest.raises(RadiusError, match="unsupported_access_control"):
        authorization(AccessResult(2, ((11, b"acl"),), PEER, bytes(16)), port, {1, 20}, accept_non_rfc_attributes=False)
    with pytest.raises(RadiusError, match="unsupported_vendor"):
        authorization(AccessResult(2, (_vsa_tlv(9, (1, b"cisco-avpair")),), PEER, bytes(16)), port, {1, 20}, accept_non_rfc_attributes=False)
    with pytest.raises(RadiusError, match="unsupported_attribute"):
        authorization(AccessResult(2, ((200, b"unknown"),), PEER, bytes(16)), port, {1, 20}, accept_non_rfc_attributes=False)
    with pytest.raises(RadiusError, match="unsupported_attribute"):
        authorization(AccessResult(2, ((241, b"ext"),), PEER, bytes(16)), port, {1, 20}, accept_non_rfc_attributes=False)


def test_decode_radius_attributes_and_safe_access_summary_full_schema():
    ms_mixed = _vsa_tlv(311, (16, b"\x01\x02\x03\x04"), (17, b"\xaa\xbb\xcc\xdd"), (99, b"ms-info"))
    cisco = _vsa_tlv(9, (1, b"shell:priv-lvl=15"))
    aruba = _vsa_tlv(14823, (1, b"guest-role"), (2, _u32(42)))
    raw_vsa = (26, struct.pack("!I", 99999) + b"raw-custom-data")
    malformed_vsa = (26, b"\xde\xad")
    raw_attrs = (
        (1, b"alice"),
        (2, b"super-secret-pw"),
        (3, b"\x01" + b"\x22" * 16),
        (6, _u32(2)),
        (8, bytes((10, 0, 0, 1))),
        (11, b"staff-acl"),
        (18, b"Hello"),
        (24, b"opaque-state"),
        (25, b"class-one"),
        (25, b"class-two"),
        (60, b"\xfe" * 16),
        (69, b"\x00\x01secret"),
        (80, b"\x99" * 16),
        (64, bytes((0, 0, 0, 13))),
        (65, bytes((0, 0, 0, 6))),
        (81, b"0020"),
        (81, b"vlan-name"),
        cisco,
        aruba,
        ms_mixed,
        raw_vsa,
        malformed_vsa,
        (200, b"custom-text"),
    )
    summary = safe_access_summary(AccessResult(2, raw_attrs, PEER, bytes(16), request_attributes=((1, b"alice"), (2, b"req-pw"))))
    assert summary["nas_code"] == 2
    assert summary["nas_code_name"] == "Access-Accept"
    assert summary["omitted"] == []
    assert len(summary["attributes"]) == len(raw_attrs)
    assert len(summary["request_attributes"]) == 2
    assert summary["request_attributes"][1]["type"] == 2
    assert summary["request_attributes"][1]["sensitive"] is True
    assert summary["request_attributes"][1]["value"] == "req-pw"

    by_index = summary["attributes"]
    # Verify sensitive flags
    sensitive_types = {a["type"] for a in by_index if a["sensitive"] and a["type"] != 26}
    assert sensitive_types == {2, 3, 24, 60, 69, 80}
    non_sensitive_types = {a["type"] for a in by_index if not a["sensitive"] and a["type"] != 26}
    assert {1, 6, 8, 11, 18, 25, 64, 65, 81, 200} <= non_sensitive_types

    # Verify Tunnel-Private-Group-ID numeric and non-numeric decoding
    tpg = [a for a in by_index if a["type"] == 81]
    assert tpg[0]["value"] == 20 and tpg[0]["display_value"] == "20" and tpg[0]["status"] == "present"
    assert tpg[1]["value"] == "vlan-name" and tpg[1]["status"] == "invalid"

    # Verify IPv4 & Enum display
    assert next(a for a in by_index if a["type"] == 6)["display_value"] == "2 (Framed)"
    assert next(a for a in by_index if a["type"] == 8)["value"] == "10.0.0.1"

    # Verify multi-valued Class preserved in order
    classes = [a["value"] for a in by_index if a["type"] == 25]
    assert classes == ["class-one", "class-two"]

    # Verify VSA decoding
    vsas = [a for a in by_index if a["type"] == 26]
    assert len(vsas) == 5

    v_cisco, v_aruba, v_ms, v_raw, v_bad = vsas
    assert v_cisco["vendor_id"] == 9 and v_cisco["vendor_name"] == "Cisco" and v_cisco["vsa_format"] == "tlv"
    assert v_cisco["sensitive"] is False and v_cisco["supported"] is False
    assert v_cisco["vendor_attributes"][0]["name"] == "Cisco-AVPair"
    assert v_cisco["vendor_attributes"][0]["value"] == "shell:priv-lvl=15"

    assert v_aruba["vendor_id"] == 14823 and v_aruba["vendor_name"] == "Aruba" and v_aruba["vsa_format"] == "tlv"
    assert [sa["name"] for sa in v_aruba["vendor_attributes"]] == ["Aruba-User-Role", "Aruba-User-Vlan"]
    assert v_aruba["vendor_attributes"][1]["value"] == 42

    assert v_ms["vendor_id"] == 311 and v_ms["vendor_name"] == "Microsoft"
    assert v_ms["sensitive"] is True
    assert [sa["sensitive"] for sa in v_ms["vendor_attributes"]] == [True, True, False]
    assert [sa["name"] for sa in v_ms["vendor_attributes"]] == ["MS-MPPE-Send-Key", "MS-MPPE-Recv-Key", "Vendor-311-Attr-99"]

    assert v_raw["vendor_id"] == 99999 and v_raw["vendor_name"] == "Vendor 99999"
    assert v_raw["vsa_format"] == "raw" and v_raw["vendor_attributes"] == []
    assert v_raw["value"] == "raw-custom-data"

    assert v_bad["vendor_id"] is None and v_bad["vendor_name"] == "Malformed VSA"
    assert v_bad["vsa_format"] == "raw" and v_bad["raw_hex"] == "dead"


@pytest.mark.asyncio
async def test_engine_strict_rejection_preserves_full_decoded_attributes_and_session_response():
    cfg = initial_configuration(1)
    cfg.paused = True
    pid = next(iter(cfg.ports))
    cfg.ports[pid].mode = "shared"
    cfg.ports[pid].shared_partner = True
    cfg.ports[pid].authentication.control = "auto"
    cfg.ports[pid].authentication.method = "mab"
    cfg.vlans[20] = Vlan(vid=20, name="Dynamic", fdb_id=1020)

    # First test strict mode rejection preserves offending VSA & Filter-Id in clients and event
    from switchlab.models import Endpoint, Source
    ep = Endpoint(id="ep-vsa", name="Host", sources=[Source(mac=MAC, interval_ms=1000)])
    cfg.endpoints[ep.id] = ep
    cfg.attachments[ep.id] = pid
    cfg.radius.accept_non_rfc_attributes = False
    engine = Engine(cfg)
    await engine.execute("advance", {"duration_ms": 1000})
    attempt_id = engine.state.radius_attempts[(pid, MAC)].id
    offending_attrs = (
        (11, b"blocked-acl"),
        _vsa_tlv(9, (1, b"cisco-role=quarantine")),
    )
    res = await engine.execute(
        "radius-result",
        {"port_id": pid, "mac": MAC, "attempt_id": attempt_id, "result": AccessResult(2, offending_attrs, PEER, bytes(16))},
    )
    assert res["accepted"] is False and res["reason"] == "unsupported_access_control"
    client_row = engine.snapshot()["authentication_clients"][0]
    assert client_row["status"] == "failed"
    names = [a["name"] for a in client_row["response"]["attributes"]]
    assert names == ["Filter-Id", "Vendor-Specific"]
    assert client_row["response"]["attributes"][1]["vendor_attributes"][0]["value"] == "cisco-role=quarantine"
    failed_evt = next(e for e in reversed(engine.state.events) if e["kind"] == "authentication-failed")
    assert [a["name"] for a in failed_evt["response"]["attributes"]] == ["Filter-Id", "Vendor-Specific"]

    # Now enable accept_non_rfc_attributes=True and verify acceptance + session.response populated
    await engine.continue_advance()
    await engine.execute("radius-settings", {"accept_non_rfc_attributes": True})
    await engine.execute("advance", {"duration_ms": 10000})
    attempt_id2 = engine.state.radius_attempts[(pid, MAC)].id
    accept_attrs = tuple(_vlan_triple(20) + [(11, b"staff-acl"), _vsa_tlv(14823, (1, b"corp-role"))])
    res2 = await engine.execute(
        "radius-result",
        {"port_id": pid, "mac": MAC, "attempt_id": attempt_id2, "result": AccessResult(2, accept_attrs, PEER, bytes(16))},
    )
    assert res2["accepted"] is True
    session = engine.state.radius_sessions[(pid, MAC)]
    assert session.policy.vid == 20
    assert session.response is not None
    assert session.response["nas_code"] == 2
    assert any(a["type"] == 26 and a["vendor_name"] == "Aruba" for a in session.response["attributes"])


@pytest.mark.asyncio
async def test_mab_exchange_captures_cleartext_user_password_as_sensitive():
    cfg = initial_configuration(1)
    pid = next(iter(cfg.ports))
    port = cfg.ports[pid]
    nas_id = resolve_nas_identity(cfg)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.setblocking(False)
    server_port = sock.getsockname()[1]
    loop = asyncio.get_running_loop()

    async def responder():
        data, addr = await loop.sock_recvfrom(sock, 4096)
        reply = _sign_access_reply(data, [(11, b"mab-acl"), _vsa_tlv(9, (1, b"mab=ok"))], code=2, secret=SECRET)
        await loop.sock_sendto(sock, reply, addr)

    task = asyncio.create_task(responder())
    try:
        server = RadiusServer(label="Local", address="127.0.0.1", port=server_port, secret=SECRET.decode())
        obs = await mab_exchange(cfg.radius, server, None, port, MAC, "sess-1", nas_identity=nas_id)
        await task
    finally:
        sock.close()

    assert obs.result is not None and obs.result.code == 2
    summary = safe_access_summary(obs.result)
    req_attrs = {a["type"]: a for a in summary["request_attributes"]}
    assert 2 in req_attrs
    assert req_attrs[2]["name"] == "User-Password"
    assert req_attrs[2]["sensitive"] is True
    assert req_attrs[2]["value"] == req_attrs[1]["value"]  # MAB sends MAC as both User-Name and User-Password
    assert req_attrs[1]["sensitive"] is False
    assert req_attrs[80]["sensitive"] is True


def test_native_decoder_captures_final_request_attributes():
    req1 = _sign_access_request(1, [(1, b"alice"), (31, b"02-00-00-00-00-11"), (79, bytes((2, 1, 0, 5, 1)))])
    chal = _sign_access_reply(req1, [(24, b"chal-state"), (79, bytes((1, 2, 0, 5, 25)))], code=11)
    req2 = _sign_access_request(2, [(1, b"alice"), (24, b"chal-state"), (32, b"SwitchLab"), (79, bytes((2, 2, 0, 5, 25)))])
    accept = _sign_access_reply(req2, [_vsa_tlv(9, (1, b"role=admin")), (79, bytes((3, 2, 0, 4)))], code=2)

    stream = bytearray()
    stream += _slr1_frame(1, 1, _slr1_packet_payload(req1))
    stream += _slr1_frame(2, 2, _slr1_packet_payload(chal, req_auth=req1[4:20]))
    stream += _slr1_frame(1, 3, _slr1_packet_payload(req2))
    stream += _slr1_frame(2, 4, _slr1_packet_payload(accept, req_auth=req2[4:20]))
    stream += _slr1_frame(7, 5, struct.pack("!8I", 1, 0, 0, 1, 0, 0, 2, 0))

    decoder = _NativeDecoder(PEER, SECRET)
    decoder.feed(bytes(stream))
    obs = decoder.finish()
    assert obs.result is not None and obs.result.code == 2
    summary = safe_access_summary(obs.result)
    req_by_type = {a["type"]: a for a in summary["request_attributes"]}
    assert req_by_type[1]["value"] == "alice"
    assert req_by_type[24]["value"] == "chal-state" and req_by_type[24]["sensitive"] is True
    assert req_by_type[32]["value"] == "SwitchLab"
    assert any(a["type"] == 26 and a["vendor_name"] == "Cisco" for a in summary["attributes"])


@pytest.mark.asyncio
async def test_coa_and_disconnect_with_vsa_respect_accept_non_rfc_attributes():
    cfg = initial_configuration(1)
    cfg.paused = True
    pid = next(iter(cfg.ports))
    cfg.ports[pid].mode = "shared"
    cfg.ports[pid].shared_partner = True
    cfg.ports[pid].authentication.control = "auto"
    cfg.vlans[20] = Vlan(vid=20, name="Dynamic", fdb_id=1020)
    cfg.radius.dynamic_authorization.enabled = True
    cfg.radius.dynamic_authorization.senders = [DynamicSender(label="DAS", address="192.0.2.4", secret=DAS_SECRET.decode())]

    engine = Engine(cfg)
    engine.dynamic.wall = lambda: 1000.0
    engine.dynamic.clock = lambda: 10.0
    session = AccessSession("sess-coa", pid, MAC, "mab", Authorization(1, "port-default"),
                            nas_identity=NasIdentity(b"Switch Lab"), user_name=b"user")
    engine.state.radius_sessions[(pid, MAC)] = session

    vsa_coa = _vsa_tlv(9, (1, b"subscriber:command=reauthenticate"))
    coa_pkt = signed_request(43, 10, ((31, MAC.encode()), vsa_coa, (55, _u32(1000))), secret=DAS_SECRET)
    verified = verify_dynamic_request(coa_pkt, DAS_SECRET)

    # Permissive (default=True): accepted and decoded attributes attached
    plan_ok = plan_dynamic_request(verified, engine.state)
    assert plan_ok.error_cause is None
    assert len(plan_ok.sessions) == 1
    assert any(a["type"] == 26 and a["vendor_name"] == "Cisco" for a in plan_ok.received_attributes)

    # Commit via radius-dynamic and verify dynamic-coa event records decoded attributes
    await engine.execute("radius-dynamic", plan_ok)
    coa_evt = next(e for e in reversed(engine.state.events) if e["kind"] == "dynamic-coa")
    assert any(a["type"] == 26 and a["vendor_name"] == "Cisco" for a in coa_evt["attributes"])

    # Strict (accept_non_rfc_attributes=False): NAK 401
    await engine.execute("radius-settings", {"accept_non_rfc_attributes": False})
    plan_strict = plan_dynamic_request(verified, engine.state)
    assert plan_strict.error_cause == 401
    assert plan_strict.sessions == ()

    # Permissive Disconnect with VSA records dynamic-disconnect event with attributes
    await engine.execute("radius-settings", {"accept_non_rfc_attributes": True})
    disc_pkt = signed_request(40, 11, ((31, MAC.encode()), vsa_coa, (55, _u32(1000))), secret=DAS_SECRET)
    plan_disc = plan_dynamic_request(verify_dynamic_request(disc_pkt, DAS_SECRET), engine.state)
    assert plan_disc.error_cause is None
    await engine.execute("radius-dynamic", plan_disc)
    disc_evt = next(e for e in reversed(engine.state.events) if e["kind"] == "dynamic-disconnect")
    assert any(a["type"] == 26 and a["vendor_name"] == "Cisco" for a in disc_evt["attributes"])
