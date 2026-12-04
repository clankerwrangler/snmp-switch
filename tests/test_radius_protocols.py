"""Tests for EAP-TTLS and EAP-TEAP models, native eapol_test config, redaction, and API flows."""
from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from switchlab.access_commands import merge_supplicant
from switchlab.api import create_app
from switchlab.csr import generate_csr, validate_csr_parameters
from switchlab.models import (
    Endpoint,
    RadiusMaterial,
    Source,
    SupplicantProfile,
    initial_configuration,
)
from switchlab.radius import build_eapol_network_config, client_identity_issue, native_exchange, resolve_nas_identity
from test_api import change, sign_in
from test_radius_engine import configured


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(cn: str, key, *, ca_key=None, ca_cert=None, ca: bool = False):
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = ca_cert.subject if ca_cert else subject
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(ca_key or key, hashes.SHA256())
    )


def _parse_eapol_conf(text: str) -> dict[str, str]:
    """Parse a single network={} block and decode hex-encoded string fields."""
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line in ("network={", "}"):
            continue
        key, value = line.split("=", 1)
        if value.startswith('"') and value.endswith('"'):
            fields[key] = value[1:-1]
        elif key in (
            "identity", "anonymous_identity", "password", "ca_cert", "domain_match",
            "client_cert", "private_key", "private_key_passwd",
            "ca_cert2", "domain_match2", "client_cert2", "private_key2", "private_key2_passwd",
            "machine_identity", "machine_password", "machine_ca_cert", "machine_domain_match",
            "machine_client_cert", "machine_private_key", "machine_private_key_passwd",
        ):
            fields[key] = bytes.fromhex(value).decode("utf-8")
        else:
            fields[key] = value
    return fields


def _two_client_materials(cfg):
    """Attach a second distinct signed client certificate material to cfg.radius.materials."""
    ca_key = make_key()
    ca_cert = make_certificate("Synthetic Second CA", ca_key, ca=True)
    m_key = make_key()
    m_cert = make_certificate("workstation-02.corp.example", m_key, ca_key=ca_key, ca_cert=ca_cert)
    from cryptography.hazmat.primitives import serialization
    second = RadiusMaterial(
        label="Machine Client Cert",
        kind="client",
        certificate=m_cert.public_bytes(serialization.Encoding.PEM).decode(),
        private_key=m_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"machine-key-pw"),
        ).decode(),
        key_password="machine-key-pw",
    )
    cfg.radius.materials[second.id] = second
    return second


def test_eapol_test_manifest_enables_ttls_and_teap_with_matching_digests():
    eap_dir = Path(__file__).resolve().parent.parent / "runtime" / "eap"
    config_bytes = (eap_dir / "eapol_test.config").read_bytes()
    config_text = config_bytes.decode("utf-8")
    manifest = json.loads((eap_dir / "source.json").read_text())

    for flag in ("CONFIG_EAP_TLS=y", "CONFIG_EAP_PEAP=y", "CONFIG_EAP_TTLS=y", "CONFIG_EAP_TEAP=y", "CONFIG_EAP_MSCHAPV2=y"):
        assert flag in config_text
    assert hashlib.sha256(config_bytes).hexdigest() == manifest["config_sha256"]
    for patch_name, expected in manifest["patches"].items():
        assert hashlib.sha256((eap_dir / patch_name).read_bytes()).hexdigest() == expected


def test_supplicant_profile_validation_for_ttls_and_teap():
    # EAP-TTLS defaults to PAP and supports PAP, MSCHAPv2, and EAP-MSCHAPv2.
    p_default = SupplicantProfile(
        method="ttls", identity="anon@corp.example", username="alice", password="pw", trust_id="ca-1",
    )
    assert p_default.inner_method == "pap"
    for inner in ("pap", "mschapv2", "eap-mschapv2"):
        p = SupplicantProfile(
            method="ttls", identity="anon@corp.example", inner_method=inner,
            username="alice", password="pw", trust_id="ca-1",
        )
        assert p.inner_method == inner

    with pytest.raises(ValidationError, match="inner username and password"):
        SupplicantProfile(method="ttls", identity="anon@corp.example", username="alice", trust_id="ca-1")
    with pytest.raises(ValidationError, match="PAP, MSCHAPv2, or EAP-MSCHAPv2"):
        SupplicantProfile(
            method="ttls", identity="anon@corp.example", inner_method="tls",
            username="alice", password="pw", trust_id="ca-1",
        )
    with pytest.raises(ValidationError, match="machine"):
        SupplicantProfile(
            method="ttls", identity="anon@corp.example", username="alice", password="pw",
            trust_id="ca-1", machine_method="tls", machine_identity="host/ws-01.corp.example",
        )

    # EAP-TEAP single User, single Machine, and Chained Machine + User.
    p_teap_user_tls = SupplicantProfile(
        method="teap", identity="anon@corp.example", inner_method="tls",
        username="alice@corp.example", trust_id="ca-1", client_identity_id="cli-1",
    )
    assert p_teap_user_tls.machine_method is None

    p_teap_user_ms = SupplicantProfile(
        method="teap", identity="anon@corp.example", inner_method="mschapv2",
        username="alice", password="pw", trust_id="ca-1",
    )
    assert p_teap_user_ms.inner_method == "mschapv2"

    p_teap_machine_tls = SupplicantProfile(
        method="teap", identity="anon@corp.example",
        machine_method="tls", machine_identity="host/ws-01.corp.example",
        machine_client_identity_id="mach-1", trust_id="ca-1",
    )
    assert p_teap_machine_tls.inner_method is None and p_teap_machine_tls.machine_method == "tls"

    p_teap_chained = SupplicantProfile(
        method="teap", identity="anon@corp.example",
        inner_method="mschapv2", username="alice", password="user-pw",
        machine_method="tls", machine_identity="host/ws-01.corp.example",
        machine_client_identity_id="mach-1", trust_id="ca-1", teap_compat_freeradius=True,
    )
    assert p_teap_chained.teap_compat_freeradius is True

    with pytest.raises(ValidationError, match="user inner method"):
        SupplicantProfile(method="teap", identity="anon@corp.example", trust_id="ca-1")
    with pytest.raises(ValidationError, match="EAP-TLS or EAP-MSCHAPv2"):
        SupplicantProfile(
            method="teap", identity="anon@corp.example", inner_method="pap",
            username="alice", password="pw", trust_id="ca-1",
        )
    with pytest.raises(ValidationError, match="inner username and password"):
        SupplicantProfile(method="teap", identity="anon@corp.example", inner_method="mschapv2", trust_id="ca-1")
    with pytest.raises(ValidationError, match="machine identity"):
        SupplicantProfile(method="teap", identity="anon@corp.example", machine_method="tls", trust_id="ca-1")
    with pytest.raises(ValidationError, match="machine password"):
        SupplicantProfile(
            method="teap", identity="anon@corp.example",
            machine_method="mschapv2", machine_identity="host/ws-01.corp.example", trust_id="ca-1",
        )


@pytest.mark.parametrize("inner,expected_phase2", [
    ("pap", "auth=PAP"),
    ("mschapv2", "auth=MSCHAPV2"),
    ("eap-mschapv2", "autheap=MSCHAPV2"),
])
def test_build_eapol_config_for_ttls_inner_methods(configured, tmp_path, inner, expected_phase2):
    cfg, _pid, _eid = configured
    trust = next(m for m in cfg.radius.materials.values() if m.kind == "ca")
    written: dict[str, Path] = {}

    def write(name: str, data: bytes) -> Path:
        p = tmp_path / name
        p.write_bytes(data)
        written[name] = p
        return p

    profile = SupplicantProfile(
        method="ttls",
        identity="anon@corp.example",
        inner_method=inner,
        username='alice"line\nbreak',
        password='p@ss"word\n123',
        trust_id=trust.id,
        server_name="radius.corp.example",
    )
    conf_text = build_eapol_network_config(cfg.radius, profile, write)
    parsed = _parse_eapol_conf(conf_text)
    assert parsed["eap"] == "TTLS"
    assert parsed["anonymous_identity"] == "anon@corp.example"
    assert parsed["identity"] == 'alice"line\nbreak'
    assert parsed["password"] == 'p@ss"word\n123'
    assert parsed["phase2"] == expected_phase2
    assert parsed["domain_match"] == "radius.corp.example"
    assert parsed["ca_cert"] == str(written["ca.pem"])
    assert "client_cert" not in parsed and "private_key" not in parsed
    assert client_identity_issue(cfg.radius, profile) is None


def test_build_eapol_config_for_teap_single_and_chained_modes(configured, tmp_path):
    cfg, _pid, _eid = configured
    trust = next(m for m in cfg.radius.materials.values() if m.kind == "ca")
    user_cert = next(m for m in cfg.radius.materials.values() if m.kind == "client")
    mach_cert = _two_client_materials(cfg)

    def make_writer(sub: str):
        base = tmp_path / sub
        base.mkdir()
        written: dict[str, Path] = {}

        def write(name: str, data: bytes) -> Path:
            p = base / name
            p.write_bytes(data)
            written[name] = p
            return p

        return write, written

    # 1. Single User EAP-TLS inside TEAP uses phase2_cert (ca_cert2/client_cert2/private_key2), NOT outer client_cert.
    w1, f1 = make_writer("user-tls")
    p1 = SupplicantProfile(
        method="teap", identity="anon@corp.example", inner_method="tls",
        username="alice@corp.example", trust_id=trust.id,
        client_identity_id=user_cert.id, server_name="radius.corp.example",
    )
    c1 = _parse_eapol_conf(build_eapol_network_config(cfg.radius, p1, w1))
    assert c1["eap"] == "TEAP"
    assert c1["anonymous_identity"] == "anon@corp.example"
    assert c1["identity"] == "alice@corp.example"
    assert c1["ca_cert"] == str(f1["ca.pem"]) and c1["ca_cert2"] == str(f1["ca.pem"])
    assert c1["domain_match"] == "radius.corp.example" and c1["domain_match2"] == "radius.corp.example"
    assert c1["client_cert2"] == str(f1["client.pem"]) and c1["private_key2"] == str(f1["client.key"])
    assert c1["phase2"].startswith("auth=TLS ")
    assert "client_cert" not in c1 and "private_key" not in c1
    assert "machine_identity" not in c1
    assert "teap_compat=freeradius" not in c1["phase1"]

    # 2. Single User EAP-MSCHAPv2 inside TEAP.
    w2, _f2 = make_writer("user-ms")
    p2 = SupplicantProfile(
        method="teap", identity="anon@corp.example", inner_method="mschapv2",
        username="alice", password="user-secret", trust_id=trust.id,
    )
    c2 = _parse_eapol_conf(build_eapol_network_config(cfg.radius, p2, w2))
    assert c2["eap"] == "TEAP" and c2["identity"] == "alice" and c2["password"] == "user-secret"
    assert c2["phase2"] == "auth=MSCHAPV2"
    assert "client_cert2" not in c2 and "machine_identity" not in c2

    # 3. Machine-only EAP-TLS inside TEAP populates machine_* AND mirrors phase2 for ALLOW_ANY servers.
    w3, f3 = make_writer("mach-only")
    p3 = SupplicantProfile(
        method="teap", identity="anon@corp.example",
        machine_method="tls", machine_identity="host/ws-02.corp.example",
        machine_client_identity_id=mach_cert.id, trust_id=trust.id,
        server_name="radius.corp.example",
    )
    c3 = _parse_eapol_conf(build_eapol_network_config(cfg.radius, p3, w3))
    assert c3["machine_identity"] == "host/ws-02.corp.example"
    assert c3["machine_client_cert"] == str(f3["machine-client.pem"])
    assert c3["machine_private_key"] == str(f3["machine-client.key"])
    assert c3["machine_private_key_passwd"] == "machine-key-pw"
    assert c3["machine_ca_cert"] == str(f3["ca.pem"])
    assert c3["machine_domain_match"] == "radius.corp.example"
    assert c3["machine_phase2"].startswith("auth=TLS ")
    assert c3["identity"] == "host/ws-02.corp.example"
    assert c3["client_cert2"] == str(f3["machine-client.pem"])
    assert c3["private_key2_passwd"] == "machine-key-pw"

    # 4. Chained Machine EAP-TLS + User EAP-MSCHAPv2 with FreeRADIUS 3.2.x compat flag.
    w4, f4 = make_writer("chained-tls-ms")
    p4 = SupplicantProfile(
        method="teap", identity="anon@corp.example",
        inner_method="mschapv2", username="alice", password="user-secret",
        machine_method="tls", machine_identity="host/ws-02.corp.example",
        machine_client_identity_id=mach_cert.id, trust_id=trust.id,
        teap_compat_freeradius=True,
    )
    c4 = _parse_eapol_conf(build_eapol_network_config(cfg.radius, p4, w4))
    assert "teap_compat=freeradius" in c4["phase1"]
    assert c4["machine_identity"] == "host/ws-02.corp.example"
    assert c4["machine_client_cert"] == str(f4["machine-client.pem"])
    assert c4["machine_phase2"].startswith("auth=TLS ")
    assert c4["identity"] == "alice" and c4["password"] == "user-secret"
    assert c4["phase2"] == "auth=MSCHAPV2"
    assert "client_cert2" not in c4

    # 5. Chained Machine EAP-TLS + User EAP-TLS with two distinct certs.
    w5, f5 = make_writer("chained-tls-tls")
    p5 = SupplicantProfile(
        method="teap", identity="anon@corp.example",
        inner_method="tls", username="alice@corp.example", client_identity_id=user_cert.id,
        machine_method="tls", machine_identity="host/ws-02.corp.example",
        machine_client_identity_id=mach_cert.id, trust_id=trust.id,
    )
    c5 = _parse_eapol_conf(build_eapol_network_config(cfg.radius, p5, w5))
    assert c5["client_cert2"] == str(f5["client.pem"])
    assert c5["machine_client_cert"] == str(f5["machine-client.pem"])
    assert c5["client_cert2"] != c5["machine_client_cert"]
    assert "teap_compat=freeradius" not in c5["phase1"]


def test_teap_client_identity_issue_checks_both_user_and_machine_certs(configured):
    cfg, _pid, _eid = configured
    trust = next(m for m in cfg.radius.materials.values() if m.kind == "ca")
    signed = next(m for m in cfg.radius.materials.values() if m.kind == "client")
    csr_gen = generate_csr(validate_csr_parameters(common_name="pending.corp.example", key_type="rsa2048"))
    pending = RadiusMaterial(
        label="Pending CSR", kind="client", csr=csr_gen.csr_pem,
        private_key=csr_gen.private_key_pem, csr_subject=csr_gen.subject, key_type="rsa2048",
    )
    cfg.radius.materials[pending.id] = pending

    p_no_user = SupplicantProfile(method="teap", identity="anon", inner_method="tls", trust_id=trust.id)
    assert client_identity_issue(cfg.radius, p_no_user) == "Client certificate not configured"

    p_pending_user = SupplicantProfile(
        method="teap", identity="anon", inner_method="tls", trust_id=trust.id, client_identity_id=pending.id,
    )
    assert client_identity_issue(cfg.radius, p_pending_user) == "Client certificate pending CSR"

    p_no_mach = SupplicantProfile(
        method="teap", identity="anon", inner_method="mschapv2", username="alice", password="pw",
        machine_method="tls", machine_identity="host/ws-01.corp.example", trust_id=trust.id,
    )
    assert client_identity_issue(cfg.radius, p_no_mach) == "Machine client certificate not configured"

    p_pending_mach = SupplicantProfile(
        method="teap", identity="anon", inner_method="tls", client_identity_id=signed.id,
        machine_method="tls", machine_identity="host/ws-01.corp.example",
        machine_client_identity_id=pending.id, trust_id=trust.id,
    )
    assert client_identity_issue(cfg.radius, p_pending_mach) == "Machine client certificate pending CSR"

    p_ready = SupplicantProfile(
        method="teap", identity="anon", inner_method="tls", client_identity_id=signed.id,
        machine_method="tls", machine_identity="host/ws-01.corp.example",
        machine_client_identity_id=signed.id, trust_id=trust.id,
    )
    assert client_identity_issue(cfg.radius, p_ready) is None


def test_ttls_and_teap_api_redaction_blank_password_retention_and_delete_refs(configured, store):
    supplied, _pid, _eid = configured
    cfg = initial_configuration(2)
    cfg.paused = True
    materials = list(supplied.radius.materials.values())
    trust = next(m for m in materials if m.kind == "ca")
    user_cert = next(m for m in materials if m.kind == "client")
    mach_cert = _two_client_materials(supplied)

    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        for mat in (trust, user_cert, mach_cert):
            assert change(client, "/radius/materials", mat.model_dump()).status_code == 200

        # 1. EAP-TTLS template + edit retaining blank password.
        r_ttls = change(client, "/radius/templates", {
            "label": "Corp TTLS PAP",
            "profile": {
                "method": "ttls",
                "identity": "anon@corp.example",
                "inner_method": "pap",
                "username": "alice",
                "password": "secret-ttls-password",
                "trust_id": trust.id,
            },
        })
        assert r_ttls.status_code == 200, r_ttls.text
        ttls_tid = r_ttls.json()["id"]
        assert change(client, "/radius/templates", {
            "id": ttls_tid,
            "profile": {"inner_method": "eap-mschapv2", "password": ""},
        }).status_code == 200
        saved_ttls = store.get("lab_catalog")["templates"][ttls_tid]["profile"]
        assert saved_ttls["inner_method"] == "eap-mschapv2"
        assert saved_ttls["password"] == "secret-ttls-password"

        # 2. Chained TEAP (Machine EAP-MSCHAPv2 + User EAP-MSCHAPv2) redacts BOTH passwords & retains on blank edit.
        r_teap_pw = change(client, "/radius/templates", {
            "label": "Chained TEAP Passwords",
            "profile": {
                "method": "teap",
                "identity": "anon@corp.example",
                "inner_method": "mschapv2",
                "username": "alice",
                "password": "secret-user-teap-pw",
                "machine_method": "mschapv2",
                "machine_identity": "host/ws-01.corp.example",
                "machine_password": "secret-machine-teap-pw",
                "trust_id": trust.id,
            },
        })
        assert r_teap_pw.status_code == 200, r_teap_pw.text
        teap_pw_tid = r_teap_pw.json()["id"]
        state_json = json.dumps(client.get("/api/v1/state").json())
        assert "secret-ttls-password" not in state_json
        assert "secret-user-teap-pw" not in state_json
        assert "secret-machine-teap-pw" not in state_json
        tpl_pub = client.get("/api/v1/state").json()["radius"]["templates"][teap_pw_tid]["profile"]
        assert tpl_pub["has_password"] is True and tpl_pub["has_machine_password"] is True
        assert "password" not in tpl_pub and "machine_password" not in tpl_pub

        # Blank password + blank machine_password retain both saved values.
        assert change(client, "/radius/templates", {
            "id": teap_pw_tid,
            "profile": {"password": "", "machine_password": "", "teap_compat_freeradius": True},
        }).status_code == 200
        saved_pw = store.get("lab_catalog")["templates"][teap_pw_tid]["profile"]
        assert saved_pw["password"] == "secret-user-teap-pw"
        assert saved_pw["machine_password"] == "secret-machine-teap-pw"
        assert saved_pw["teap_compat_freeradius"] is True

        # Switching machine_method to TLS wipes stored machine_password cleanly.
        assert change(client, "/radius/templates", {
            "id": teap_pw_tid,
            "profile": {
                "machine_method": "tls",
                "machine_client_identity_id": mach_cert.id,
                "machine_password": "",
            },
        }).status_code == 200
        saved_switched = store.get("lab_catalog")["templates"][teap_pw_tid]["profile"]
        assert saved_switched["machine_method"] == "tls"
        assert saved_switched["machine_password"] is None
        assert saved_switched["machine_client_identity_id"] == mach_cert.id

        # 3. Assign Chained TEAP (Machine cert + User cert) to an endpoint and check delete protection on BOTH certs!
        ep_id = change(client, "/endpoints", {
            "name": "TEAP Workstation",
            "sources": [{"mac": "02:00:00:00:00:99"}],
        }).json()["id"]
        src_id = client.get("/api/v1/state").json()["endpoints"][ep_id]["sources"][0]["id"]
        assert change(client, f"/endpoints/{ep_id}/supplicant", {
            "source_id": src_id,
            "profile": {
                "method": "teap",
                "identity": "anon@corp.example",
                "inner_method": "tls",
                "username": "alice@corp.example",
                "client_identity_id": user_cert.id,
                "machine_method": "tls",
                "machine_identity": "host/ws-02.corp.example",
                "machine_client_identity_id": mach_cert.id,
                "trust_id": trust.id,
            },
        }).status_code == 200

        del_mach = change(client, f"/radius/materials/{mach_cert.id}", method="DELETE")
        assert del_mach.status_code == 422
        mach_msg = json.dumps(del_mach.json())
        assert "TEAP Workstation" in mach_msg and "02:00:00:00:00:99" in mach_msg and "Machine cert" in mach_msg
        assert "Chained TEAP Passwords" in mach_msg

        del_user = change(client, f"/radius/materials/{user_cert.id}", method="DELETE")
        assert del_user.status_code == 422
        user_msg = json.dumps(del_user.json())
        assert "TEAP Workstation" in user_msg and "02:00:00:00:00:99" in user_msg and "Client cert" in user_msg


def test_access_state_context_digest_tracks_teap_machine_cert_changes(configured):
    from switchlab.engine import Engine
    cfg, pid, eid = configured
    trust = next(m for m in cfg.radius.materials.values() if m.kind == "ca")
    mach_cert = _two_client_materials(cfg)
    src = cfg.endpoints[eid].sources[0]
    src.supplicant = SupplicantProfile(
        method="teap",
        identity="anon@corp.example",
        inner_method="mschapv2",
        username="alice",
        password="pw",
        machine_method="tls",
        machine_identity="host/ws-02.corp.example",
        machine_client_identity_id=mach_cert.id,
        trust_id=trust.id,
    )
    engine = Engine(cfg)
    d1 = engine.state.authentication_context(pid, src.mac)
    assert d1 is not None

    # Rotating the machine cert material must change the authentication context digest!
    alt_key = make_key()
    alt_cert = make_certificate("workstation-02-rotated.corp.example", alt_key)
    from cryptography.hazmat.primitives import serialization
    engine.state.cfg.radius.materials[mach_cert.id] = RadiusMaterial(
        id=mach_cert.id,
        label=mach_cert.label,
        kind="client",
        certificate=alt_cert.public_bytes(serialization.Encoding.PEM).decode(),
        private_key=alt_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )
    d2 = engine.state.authentication_context(pid, src.mac)
    assert d2 is not None and d2 != d1


def test_persisted_pre_ttls_teap_database_loads_and_reboots_cleanly(configured, tmp_path):
    """Simulate booting against a real persisted 4920732 SQLite DB lacking new SupplicantProfile fields."""
    from cryptography.fernet import Fernet
    from switchlab.models import SupplicantTemplate
    from switchlab.storage import Store, split_configuration

    supplied, _pid, _eid = configured
    trust = next(m for m in supplied.radius.materials.values() if m.kind == "ca")
    client_cert = next(m for m in supplied.radius.materials.values() if m.kind == "client")

    db_path = tmp_path / "upgrade.db"
    key = Fernet.generate_key()
    store = Store(str(db_path), key)
    try:
        # Build a live multi-switch DB containing existing EAP-TLS & PEAP templates + endpoints.
        cfg = initial_configuration(2)
        cfg.paused = True
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)
            for mat in (trust, client_cert):
                assert change(client, "/radius/materials", mat.model_dump()).status_code == 200
            tls_tpl = change(client, "/radius/templates", {
                "label": "Existing TLS",
                "profile": {
                    "method": "tls", "identity": "host/ws-01.corp.example",
                    "trust_id": trust.id, "client_identity_id": client_cert.id,
                },
            })
            assert tls_tpl.status_code == 200
            peap_tpl = change(client, "/radius/templates", {
                "label": "Existing PEAP",
                "profile": {
                    "method": "peap", "identity": "anon@corp.example",
                    "username": "alice", "password": "legacy-peap-password",
                    "trust_id": trust.id,
                },
            })
            assert peap_tpl.status_code == 200
            ep_id = change(client, "/endpoints", {
                "name": "Legacy Endpoint",
                "sources": [{"mac": "02:00:00:00:00:44"}, {"mac": "02:00:00:00:00:45"}],
            }).json()["id"]
            srcs = client.get("/api/v1/state").json()["endpoints"][ep_id]["sources"]
            assert change(client, f"/endpoints/{ep_id}/supplicant", {
                "source_id": srcs[0]["id"], "template_id": tls_tpl.json()["id"],
            }).status_code == 200
            assert change(client, f"/endpoints/{ep_id}/supplicant", {
                "source_id": srcs[1]["id"], "template_id": peap_tpl.json()["id"],
            }).status_code == 200
            assert change(client, "/switch/save").status_code == 200

        # Strip ALL 6 new additive SupplicantProfile fields from BOTH lab_catalog AND sw-1's lab_configuration
        # so the persisted SQLite DB matches the exact pre-TTLS/TEAP 4920732 stored JSON shape!
        new_fields = (
            "inner_method", "machine_method", "machine_identity",
            "machine_client_identity_id", "machine_password", "teap_compat_freeradius",
        )

        def strip_profile(p):
            if isinstance(p, dict):
                for name in new_fields:
                    p.pop(name, None)

        catalog = store.get("lab_catalog")
        for tpl in catalog["templates"].values():
            strip_profile(tpl["profile"])
        for ep in catalog["endpoints"].values():
            for src in ep["sources"]:
                strip_profile(src.get("supplicant"))

        sw_store = store.scoped("sw-1")
        lab_cfg = sw_store.get("lab_configuration")
        for tpl in lab_cfg["radius"]["templates"].values():
            strip_profile(tpl["profile"])
        for ep in lab_cfg["endpoints"].values():
            for src in ep["sources"]:
                strip_profile(src.get("supplicant"))
        with store.transaction():
            store.put("lab_catalog", catalog)
            sw_store.put("lab_configuration", lab_cfg)
    finally:
        store.close()

    # Reopen from disk: BOTH scoped Store.load() AND full create_app() + /switch/reboot MUST succeed!
    reopened = Store(str(db_path), key)
    try:
        loaded_cfg = reopened.scoped("sw-1").load()
        assert len(loaded_cfg.radius.templates) == 2
        with TestClient(create_app(reopened)) as client:
            login = client.post("/api/v1/auth/login", json={"password": "fixture-password-123"})
            assert login.status_code == 200, login.text
            client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
            state = client.get("/api/v1/state").json()
            assert {t["label"] for t in state["radius"]["templates"].values()} == {"Existing TLS", "Existing PEAP"}
            assert state["endpoints"][ep_id]["sources"][0]["supplicant"]["method"] == "tls"
            assert state["endpoints"][ep_id]["sources"][1]["supplicant"]["method"] == "peap"
            assert state["endpoints"][ep_id]["sources"][1]["supplicant"]["has_password"] is True
            assert change(client, "/switch/reboot").status_code == 200
            after_reboot = client.get("/api/v1/state").json()
            assert after_reboot["endpoints"][ep_id]["sources"][1]["supplicant"]["has_password"] is True
    finally:
        reopened.close()

