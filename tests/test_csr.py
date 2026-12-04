"""End-to-end tests for X.509 CSR generation, signed-cert import, redaction, RBAC, and durability."""
from __future__ import annotations

import base64
import datetime
import json

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

from switchlab.api import create_app
from switchlab.csr import UPN_OID, der_decode_utf8_string, der_encode_utf8_string
from switchlab.models import Configuration, RadiusMaterial, initial_configuration
from switchlab.storage import Store, split_configuration
from test_api import change, sign_in
from test_management import ADMIN, VIEWER, configure, identity, use


def _make_ca(common_name: str = "Synthetic Root CA", issuer_key=None, issuer_cert=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return key, cert


def _sign_csr(csr_pem: str, ca_key, ca_cert) -> x509.Certificate:
    csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    assert csr.is_signature_valid
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=90))
    )
    for ext in csr.extensions:
        builder = builder.add_extension(ext.value, critical=ext.critical)
    return builder.sign(ca_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_der_utf8_string_short_and_long_roundtrip():
    short_upn = "alice@corp.example"
    enc_short = der_encode_utf8_string(short_upn)
    assert enc_short[0] == 0x0C and enc_short[1] == len(short_upn.encode("utf-8"))
    assert der_decode_utf8_string(enc_short) == short_upn

    long_upn = ("a" * 140) + "@corp.example"
    enc_long = der_encode_utf8_string(long_upn)
    assert enc_long[0] == 0x0C and enc_long[1] == 0x81 and enc_long[2] == len(long_upn.encode("utf-8"))
    assert der_decode_utf8_string(enc_long) == long_upn


@pytest.mark.parametrize("key_type,expected_key_cls,expected_size,expect_encipher", [
    ("rsa2048", rsa.RSAPublicKey, 2048, True),
    ("rsa3072", rsa.RSAPublicKey, 3072, True),
    ("ec256", ec.EllipticCurvePublicKey, 256, False),
])
def test_generate_csr_key_types_extensions_and_upn_san(store, key_type, expected_key_cls, expected_size, expect_encipher):
    cfg = initial_configuration(2)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        ep_id = change(client, "/endpoints", {"name": "workstation-01", "sources": [{"mac": "02:00:00:00:00:31"}]}).json()["id"]
        resp = change(client, "/radius/materials/csr", {
            "label": f"Workstation {key_type}",
            "common_name": "workstation-01.corp.example",
            "key_type": key_type,
            "dns_names": "workstation-01.corp.example, alt.corp.example, WORKSTATION-01.corp.example",
            "upn": "workstation-01$@corp.example",
            "email": "alice@corp.example",
            "organization": "Lab Org",
            "organizational_unit": "Endpoints",
            "country": "de",
            "endpoint_id": ep_id,
        })
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status"] == "pending_csr"
        assert body["key_type"] == key_type
        assert body["endpoint_id"] == ep_id
        assert body["subject"] == "CN=workstation-01.corp.example,OU=Endpoints,O=Lab Org,C=DE"
        assert body["csr"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
        assert "PRIVATE KEY" not in resp.text

        csr = x509.load_pem_x509_csr(body["csr"].encode("ascii"))
        assert csr.is_signature_valid
        assert isinstance(csr.signature_hash_algorithm, hashes.SHA256)
        pub = csr.public_key()
        assert isinstance(pub, expected_key_cls)
        assert pub.key_size == expected_size

        bc = csr.extensions.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical is True and bc.value.ca is False

        ku = csr.extensions.get_extension_for_class(x509.KeyUsage)
        assert ku.critical is True
        assert ku.value.digital_signature is True
        assert ku.value.key_encipherment is expect_encipher
        assert ku.value.key_cert_sign is False

        eku = csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        assert list(eku.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]

        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert san.get_values_for_type(x509.DNSName) == ["workstation-01.corp.example", "alt.corp.example"]
        assert san.get_values_for_type(x509.RFC822Name) == ["alice@corp.example"]
        other_names = san.get_values_for_type(x509.OtherName)
        assert len(other_names) == 1
        assert other_names[0].type_id == UPN_OID
        assert der_decode_utf8_string(other_names[0].value) == "workstation-01$@corp.example"


def test_csr_without_san_omits_san_extension_and_rejects_bad_inputs(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        resp = change(client, "/radius/materials/csr", {
            "label": "Minimal CSR",
            "common_name": "minimal-host",
        })
        assert resp.status_code == 200, resp.text
        csr = x509.load_pem_x509_csr(resp.json()["csr"].encode("ascii"))
        assert csr.is_signature_valid
        with pytest.raises(x509.ExtensionNotFound):
            csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)

        for bad in (
            {"label": "   ", "common_name": "ok"},
            {"label": "Bad CN", "common_name": "   "},
            {"label": "Bad Key", "common_name": "ok", "key_type": "rsa1024"},
            {"label": "Bad Country", "common_name": "ok", "country": "USA"},
            {"label": "Bad DNS", "common_name": "ok", "dns_names": ["not a valid dns!"]},
            {"label": "Bad UPN", "common_name": "ok", "upn": "missing-at-sign"},
            {"label": "Bad Email", "common_name": "ok", "email": "not-an-email"},
        ):
            r = change(client, "/radius/materials/csr", bad)
            assert r.status_code == 422, (bad, r.text)


def test_complete_csr_pem_chain_and_der_leaf_and_eap_tls_gating(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    root_key, root_cert = _make_ca("Test Root CA")
    inter_key, inter_cert = _make_ca("Test Intermediate CA", root_key, root_cert)
    other_key = ec.generate_private_key(ec.SECP256R1())
    other_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong-key")]))
        .sign(other_key, hashes.SHA256())
    )
    wrong_leaf = _sign_csr(other_csr.public_bytes(serialization.Encoding.PEM).decode("ascii"), inter_key, inter_cert)

    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        ca_id = change(client, "/radius/materials", {
            "label": "Lab CA",
            "kind": "ca",
            "certificate": _pem(root_cert) + _pem(inter_cert),
        }).json()["id"]
        ep_id = change(client, "/endpoints", {
            "name": "workstation-01",
            "sources": [{"mac": "02:00:00:00:00:41"}],
        }).json()["id"]
        source_id = client.get("/api/v1/state").json()["endpoints"][ep_id]["sources"][0]["id"]

        # 1. Create pending CSR (RSA 2048) and verify pending CSR & blank client cert can be saved in EAP-TLS profiles/templates.
        csr1 = change(client, "/radius/materials/csr", {
            "label": "workstation-01 PEM chain",
            "common_name": "workstation-01.corp.example",
            "key_type": "rsa2048",
            "dns_names": ["workstation-01.corp.example"],
            "endpoint_id": ep_id,
        }).json()
        csr1_id = csr1["id"]

        state_pending = client.get("/api/v1/state").json()
        mat_pending = state_pending["radius"]["materials"][csr1_id]
        assert mat_pending["status"] == "pending_csr"
        assert mat_pending["has_certificate"] is False
        assert mat_pending["has_private_key"] is True
        assert mat_pending["has_csr"] is True
        assert mat_pending["csr"] == csr1["csr"]
        assert "private_key" not in mat_pending and "key_password" not in mat_pending

        # Saving an EAP-TLS template with no client cert and no server_name succeeds.
        blank_tpl = change(client, "/radius/templates", {
            "label": "Certless TLS template",
            "profile": {
                "method": "tls",
                "identity": "host/workstation-01.corp.example",
                "trust_id": ca_id,
                "client_identity_id": None,
                "server_name": None,
            },
        })
        assert blank_tpl.status_code == 200, blank_tpl.text
        blank_tpl_id = blank_tpl.json()["id"]
        saved_blank_tpl = client.get("/api/v1/state").json()["radius"]["templates"][blank_tpl_id]["profile"]
        assert saved_blank_tpl["client_identity_id"] is None
        assert saved_blank_tpl["server_name"] is None

        # Saving an EAP-TLS endpoint profile and template referencing a pending CSR succeeds.
        pending_source = change(client, f"/endpoints/{ep_id}/supplicant", {
            "source_id": source_id,
            "profile": {
                "method": "tls",
                "identity": "host/workstation-01.corp.example",
                "trust_id": ca_id,
                "client_identity_id": csr1_id,
                "server_name": "",
            },
        })
        assert pending_source.status_code == 200, pending_source.text

        pending_tpl = change(client, "/radius/templates", {
            "label": "Pending TLS template",
            "profile": {
                "method": "tls",
                "identity": "host/workstation-01.corp.example",
                "trust_id": ca_id,
                "client_identity_id": csr1_id,
                "server_name": "nps.corp.example",
            },
        })
        assert pending_tpl.status_code == 200, pending_tpl.text

        # Referenced pending CSR is protected from accidental deletion (422).
        del_blocked = change(client, f"/radius/materials/{csr1_id}", method="DELETE")
        assert del_blocked.status_code == 422

        # 2. Mismatched key rejected cleanly with 422.
        mismatch = change(client, f"/radius/materials/{csr1_id}/certificate", {
            "certificate": _pem(wrong_leaf),
        })
        assert mismatch.status_code == 422
        assert mismatch.json()["detail"] == "Certificate public key does not match the stored private key"

        # 3. Completing a CA record or missing ID fails cleanly.
        assert change(client, f"/radius/materials/{ca_id}/certificate", {"certificate": _pem(wrong_leaf)}).status_code == 422
        assert change(client, "/radius/materials/does-not-exist/certificate", {"certificate": _pem(wrong_leaf)}).status_code == 404

        # 4. Non-CA cert appended in chain fails with 422.
        leaf1 = _sign_csr(csr1["csr"], inter_key, inter_cert)
        bad_chain = change(client, f"/radius/materials/{csr1_id}/certificate", {
            "certificate": _pem(leaf1) + _pem(wrong_leaf),
        })
        assert bad_chain.status_code == 422

        # 5. Valid PEM chain (leaf + intermediate CA) promotes CSR -> ready client cert in place!
        completed1 = change(client, f"/radius/materials/{csr1_id}/certificate", {
            "certificate": _pem(leaf1) + _pem(inter_cert),
        })
        assert completed1.status_code == 200, completed1.text
        c1_body = completed1.json()
        assert c1_body["status"] == "ready"
        assert c1_body["chain_length"] == 2
        assert "PRIVATE KEY" not in completed1.text and "BEGIN CERTIFICATE" not in completed1.text

        state_ready = client.get("/api/v1/state").json()
        mat_ready = state_ready["radius"]["materials"][csr1_id]
        assert mat_ready["status"] == "ready"
        assert mat_ready["has_certificate"] is True
        assert mat_ready["has_private_key"] is True
        assert mat_ready["has_csr"] is False
        assert mat_ready["csr"] is None
        assert "BEGIN CERTIFICATE" not in json.dumps(state_ready)
        assert "PRIVATE KEY" not in json.dumps(state_ready)
        # Linked endpoint profile remains bound to csr1_id with no re-edit needed.
        assert state_ready["endpoints"][ep_id]["sources"][0]["supplicant"]["client_identity_id"] == csr1_id
        assert state_ready["endpoints"][ep_id]["sources"][0]["supplicant"]["server_name"] is None

        # 6. Second CSR (ECDSA P-256) completed via raw binary DER (Windows AD CS .cer/.der style)!
        csr2 = change(client, "/radius/materials/csr", {
            "label": "workstation-02 DER",
            "common_name": "workstation-02.corp.example",
            "key_type": "ec256",
            "dns_names": ["workstation-02.corp.example"],
        }).json()
        leaf2 = _sign_csr(csr2["csr"], inter_key, inter_cert)
        der_bytes = leaf2.public_bytes(serialization.Encoding.DER)
        assert b"BEGIN CERTIFICATE" not in der_bytes
        completed2 = change(client, f"/radius/materials/{csr2['id']}/certificate", {
            "certificate_der": base64.b64encode(der_bytes).decode("ascii"),
        })
        assert completed2.status_code == 200, completed2.text
        assert completed2.json()["status"] == "ready"
        assert completed2.json()["chain_length"] == 1
        stored2 = client.app.state.topology.get_engine().state.cfg.radius.materials[csr2["id"]]
        assert stored2.certificate.startswith("-----BEGIN CERTIFICATE-----")
        assert stored2.csr is None

        # Assign DER-imported cert to a template to verify full EAP-TLS compatibility.
        ok_tpl = change(client, "/radius/templates", {
            "label": "ECDSA TLS Template",
            "profile": {
                "method": "tls",
                "identity": "host/workstation-02.corp.example",
                "trust_id": ca_id,
                "client_identity_id": csr2["id"],
                "server_name": "nps.corp.example",
            },
        })
        assert ok_tpl.status_code == 200, ok_tpl.text

        # Soft endpoint_id association must NOT block endpoint deletion.
        assert change(client, f"/endpoints/{ep_id}", method="DELETE").status_code == 200


def test_csr_redaction_rbac_csrf_optimistic_concurrency_and_persistence(tmp_path):
    db_path = str(tmp_path / "csr-persist.db")
    key = Fernet.generate_key()
    root_key, root_cert = _make_ca("Persist CA")

    store1 = Store(db_path, key)
    try:
        cfg = initial_configuration(2)
        cfg.paused = True
        with TestClient(create_app(store1, cfg)) as client:
            admin = identity(client, setup=True)
            use(client, admin)
            configure(client, enabled=True, password=VIEWER)
            viewer = identity(client, "local-viewer", VIEWER)

            use(client, admin)
            rev = client.get("/api/v1/state").json()["configuration_revision"]

            # Viewer RBAC blocked (403) on CSR create and cert complete.
            use(client, viewer)
            assert client.post("/api/v1/radius/materials/csr", json={
                "label": "Viewer CSR",
                "common_name": "viewer-host",
                "expected_configuration_revision": rev,
            }).status_code == 403
            assert client.post("/api/v1/radius/materials/any-id/certificate", json={
                "certificate": _pem(root_cert),
                "expected_configuration_revision": rev,
            }).status_code == 403

            # Admin with bad CSRF rejected (403); stale revision rejected (409).
            use(client, admin)
            assert client.post(
                "/api/v1/radius/materials/csr",
                json={"label": "No CSRF", "common_name": "host", "expected_configuration_revision": rev},
                headers={"X-CSRF-Token": "wrong-csrf"},
            ).status_code == 403
            assert client.post(
                "/api/v1/radius/materials/csr",
                json={"label": "Stale rev", "common_name": "host", "expected_configuration_revision": rev + 99},
            ).status_code == 409

            # Generate 2 CSRs: leave one pending, complete the other.
            pending_resp = client.post("/api/v1/radius/materials/csr", json={
                "label": "Pending Device",
                "common_name": "pending-dev",
                "key_type": "ec256",
                "upn": "pending-dev$@corp.example",
                "expected_configuration_revision": rev,
            })
            assert pending_resp.status_code == 200, pending_resp.text
            pending_id = pending_resp.json()["id"]
            rev = pending_resp.json()["configuration_revision"]

            done_resp = client.post("/api/v1/radius/materials/csr", json={
                "label": "Signed Device",
                "common_name": "signed-dev",
                "key_type": "rsa2048",
                "expected_configuration_revision": rev,
            })
            assert done_resp.status_code == 200, done_resp.text
            done_id = done_resp.json()["id"]
            done_csr = done_resp.json()["csr"]
            rev = done_resp.json()["configuration_revision"]

            # Stale revision on complete-csr returns 409.
            signed_leaf = _sign_csr(done_csr, root_key, root_cert)
            assert client.post(f"/api/v1/radius/materials/{done_id}/certificate", json={
                "certificate": _pem(signed_leaf),
                "expected_configuration_revision": rev + 5,
            }).status_code == 409

            comp = client.post(f"/api/v1/radius/materials/{done_id}/certificate", json={
                "certificate": _pem(signed_leaf),
                "expected_configuration_revision": rev,
            })
            assert comp.status_code == 200, comp.text
            rev = comp.json()["configuration_revision"]

            # Verify private keys are encrypted at rest in SQLite & never leak on /state, /events, or /scenarios/export.
            raw_blobs = b"".join(bytes(row[0]) for row in store1.db.execute("SELECT value FROM kv"))
            assert b"BEGIN PRIVATE KEY" not in raw_blobs
            assert b"BEGIN CERTIFICATE REQUEST" not in raw_blobs

            state_json = json.dumps(client.get("/api/v1/state").json())
            events_json = json.dumps(client.get("/api/v1/events").json())
            export_json = json.dumps(client.get("/api/v1/scenarios/export").json())
            topo_export_json = json.dumps(client.get("/api/v1/topology/export").json())
            for blob in (state_json, events_json, export_json, topo_export_json):
                assert "PRIVATE KEY" not in blob
            assert "BEGIN CERTIFICATE REQUEST" not in export_json
            assert "BEGIN CERTIFICATE REQUEST" not in topo_export_json
            assert "BEGIN CERTIFICATE REQUEST" not in events_json

            # Save startup and reboot to verify durability across both reboot and process restart.
            assert client.post("/api/v1/switch/save", json={"expected_configuration_revision": rev}).status_code == 200
            rev = client.get("/api/v1/state").json()["configuration_revision"]
            assert client.post("/api/v1/switch/reboot", json={"expected_configuration_revision": rev}).status_code == 200
            after_reboot = client.get("/api/v1/state").json()["radius"]["materials"]
            assert after_reboot[pending_id]["status"] == "pending_csr"
            assert after_reboot[pending_id]["has_private_key"] is True
            assert after_reboot[done_id]["status"] == "ready"
            assert after_reboot[done_id]["has_certificate"] is True
    finally:
        store1.close()

    # Reopen from disk with same Fernet key and confirm full restoration.
    store2 = Store(db_path, key)
    try:
        with TestClient(create_app(store2)) as client2:
            admin2 = identity(client2, password=ADMIN)
            use(client2, admin2)
            reloaded = client2.get("/api/v1/state").json()["radius"]["materials"]
            assert reloaded[pending_id]["status"] == "pending_csr"
            assert reloaded[pending_id]["csr"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
            assert reloaded[pending_id]["csr_subject"] == "CN=pending-dev"
            assert reloaded[pending_id]["key_type"] == "ec256"
            assert reloaded[done_id]["status"] == "ready"
            assert reloaded[done_id]["has_certificate"] is True
            assert reloaded[done_id]["has_private_key"] is True
            assert reloaded[done_id]["csr"] is None

            # Can still sign and complete the persisted pending CSR after restart!
            rev2 = client2.get("/api/v1/state").json()["configuration_revision"]
            late_leaf = _sign_csr(reloaded[pending_id]["csr"], root_key, root_cert)
            late_comp = client2.post(f"/api/v1/radius/materials/{pending_id}/certificate", json={
                "certificate": _pem(late_leaf),
                "expected_configuration_revision": rev2,
            })
            assert late_comp.status_code == 200, late_comp.text
            assert late_comp.json()["status"] == "ready"
    finally:
        store2.close()


def test_legacy_v5_store_without_csr_fields_loads_cleanly(tmp_path):
    """Pre-CSR v5 SQLite databases lacking additive CSR fields on RadiusMaterial must load cleanly."""
    db_path = str(tmp_path / "legacy-material.db")
    key = Fernet.generate_key()
    root_key, root_cert = _make_ca("Legacy CA")
    cfg = initial_configuration(2)
    ca = RadiusMaterial(label="Legacy CA", kind="ca", certificate=_pem(root_cert))
    cfg.radius.materials[ca.id] = ca
    lab, startup = split_configuration(cfg)
    # Strip the new additive CSR fields to simulate a pre-CSR persisted v5 DB.
    for mat in lab["radius"]["materials"].values():
        for field in ("csr", "csr_subject", "key_type", "endpoint_id"):
            mat.pop(field, None)

    store = Store(db_path, key)
    try:
        with store.transaction():
            store.put("configuration_format", 2)
            store.put("lab_configuration", lab)
            store.put("startup_configuration", startup)
            store.put("startup_revision", 1)
        loaded = store.load()
        assert isinstance(loaded, Configuration)
        assert loaded.radius.materials[ca.id].label == "Legacy CA"
        assert loaded.radius.materials[ca.id].csr is None
        assert loaded.radius.materials[ca.id].endpoint_id is None
    finally:
        store.close()


@pytest.mark.asyncio
async def test_optional_server_name_validation_and_native_domain_match_config(monkeypatch):
    import asyncio
    from pathlib import Path
    from pydantic import ValidationError
    from switchlab.csr import CsrParameters, generate_csr
    from switchlab.models import RadiusServer, SupplicantProfile
    import switchlab.radius as radius

    # Blank / whitespace server_name normalizes to None; invalid DNS is still rejected.
    p_none = SupplicantProfile(method="tls", identity="host/workstation-01.corp.example", trust_id="ca-1", server_name=None)
    p_blank = SupplicantProfile(method="tls", identity="host/workstation-01.corp.example", trust_id="ca-1", server_name="   ")
    p_set = SupplicantProfile(method="tls", identity="host/workstation-01.corp.example", trust_id="ca-1", server_name="  NPS.Corp.Example ")
    assert p_none.server_name is None
    assert p_blank.server_name is None
    assert p_set.server_name == "nps.corp.example"
    for bad in ("*.corp.example", "bad host", "bad..example", "-leading.example"):
        with pytest.raises(ValidationError):
            SupplicantProfile(method="tls", identity="alice@corp.example", trust_id="ca-1", server_name=bad)

    # Verify native_exchange omits domain_match= when server_name is None, and includes it when set.
    root_key, root_cert = _make_ca("Native Config CA")
    generated = generate_csr(CsrParameters(common_name="workstation-01.corp.example", key_type="ec256"))
    leaf = _sign_csr(generated.csr_pem, root_key, root_cert)
    cfg = initial_configuration(1)
    ca = RadiusMaterial(label="Root CA", kind="ca", certificate=_pem(root_cert))
    client_mat = RadiusMaterial(label="Workstation", kind="client", certificate=_pem(leaf), private_key=generated.private_key_pem)
    cfg.radius.materials = {ca.id: ca, client_mat.id: client_mat}
    server = RadiusServer(label="NPS", address="192.0.2.10", secret="synthetic-shared-secret")
    port = next(iter(cfg.ports.values()))

    captured_configs: list[str] = []
    monkeypatch.setattr(radius, "eap_capability", lambda executable=None: {"available": True, "reason": None})

    async def fake_exec(*command, **kwargs):
        conf_path = Path(command[command.index("-c") + 1])
        captured_configs.append(conf_path.read_text(encoding="utf-8"))
        raise OSError("stop-after-capture")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    nas = radius.resolve_nas_identity(cfg)

    for sname in (None, "nps.corp.example"):
        prof = SupplicantProfile(
            method="tls",
            identity="host/workstation-01.corp.example",
            trust_id=ca.id,
            client_identity_id=client_mat.id,
            server_name=sname,
        )
        with pytest.raises(radius.RadiusError, match="native_unavailable"):
            await radius.native_exchange(cfg.radius, server, prof, port, "02:00:00:00:00:51", "sess-1", nas_identity=nas)

    assert len(captured_configs) == 2
    assert "ca_cert=" in captured_configs[0] and "domain_match=" not in captured_configs[0]
    assert "ca_cert=" in captured_configs[1]
    assert f"domain_match={'nps.corp.example'.encode().hex()}" in captured_configs[1]


@pytest.mark.asyncio
async def test_pending_csr_and_missing_cert_eap_tls_live_failure_and_promotion():
    from switchlab.csr import CsrParameters, generate_csr
    from switchlab.engine import Engine
    from switchlab.models import Endpoint, RadiusServer, Source, SupplicantProfile
    from switchlab.radius import AccessResult, NativeObservation, RadiusError, native_exchange, resolve_nas_identity

    root_key, root_cert = _make_ca("Lifecycle CA")
    cfg = initial_configuration(1)
    cfg.paused = True
    ca = RadiusMaterial(label="Lifecycle CA", kind="ca", certificate=_pem(root_cert))
    generated = generate_csr(CsrParameters(common_name="workstation-01.corp.example", key_type="ec256"))
    pending = RadiusMaterial(
        label="workstation-01",
        kind="client",
        certificate=None,
        private_key=generated.private_key_pem,
        csr=generated.csr_pem,
        csr_subject=generated.subject,
        key_type="ec256",
    )
    cfg.radius.materials = {ca.id: ca, pending.id: pending}
    cfg.radius.servers = [RadiusServer(label="NPS", address="192.0.2.20", secret="synthetic-shared-secret")]

    mac = "02:00:00:00:00:61"
    ep = Endpoint(
        name="workstation-01",
        sources=[Source(
            mac=mac,
            supplicant=SupplicantProfile(
                method="tls",
                identity="host/workstation-01.corp.example",
                trust_id=ca.id,
                client_identity_id=None,
                server_name=None,
            ),
        )],
    )
    cfg.endpoints[ep.id] = ep
    pid = next(iter(cfg.ports))
    cfg.attachments[ep.id] = pid
    cfg.ports[pid].authentication.control = "auto"

    engine = Engine(cfg)
    server = cfg.radius.servers[0]
    port = cfg.ports[pid]
    nas = resolve_nas_identity(cfg)

    # 1. Missing client certificate fails gracefully in both native_exchange and Authentication.authenticate.
    with pytest.raises(RadiusError, match="Client certificate not configured"):
        await native_exchange(cfg.radius, server, ep.sources[0].supplicant, port, mac, "sess-none", nas_identity=nas)

    started1 = await engine.execute("radius-begin", {"port_id": pid, "mac": mac})
    outcome1 = await engine.authentication.authenticate(pid, mac, started1["attempt_id"])
    assert outcome1["accepted"] is False
    client_row1 = engine.snapshot()["authentication_clients"][0]
    assert client_row1["status"] == "failed"
    assert client_row1["reason"] == "Client certificate not configured"

    # 2. Pending CSR assigned to endpoint fails gracefully with "Client certificate pending CSR".
    await engine.execute("source-supplicant-save", {
        "id": ep.id,
        "source_id": ep.sources[0].id,
        "profile": {
            "method": "tls",
            "identity": "host/workstation-01.corp.example",
            "trust_id": ca.id,
            "client_identity_id": pending.id,
            "server_name": None,
        },
    })
    with pytest.raises(RadiusError, match="Client certificate pending CSR"):
        await native_exchange(
            engine.state.cfg.radius, server, engine.state.cfg.endpoints[ep.id].sources[0].supplicant,
            port, mac, "sess-pending", nas_identity=nas,
        )

    started2 = await engine.execute("radius-begin", {"port_id": pid, "mac": mac})
    outcome2 = await engine.authentication.authenticate(pid, mac, started2["attempt_id"])
    assert outcome2["accepted"] is False
    client_row2 = engine.snapshot()["authentication_clients"][0]
    assert client_row2["status"] == "failed"
    assert client_row2["reason"] == "Client certificate pending CSR"

    # 3. Importing the signed certificate onto the pending CSR promotes it in place and makes
    #    the linked endpoint immediately ready for live EAP-TLS without re-editing the profile!
    signed_leaf = _sign_csr(generated.csr_pem, root_key, root_cert)
    await engine.execute("radius-material-complete-csr", {
        "id": pending.id,
        "certificate": _pem(signed_leaf),
    })
    # Prior pending-CSR failure status must have been invalidated by context change.
    assert engine.state.radius_status[(pid, mac)]["status"] == "invalidated"

    started3 = await engine.execute("radius-begin", {"port_id": pid, "mac": mac})
    seen_cert: list[str] = []

    async def fake_tls_exchange(settings, srv, profile, p, addr, sess_id, **kwargs):
        mat = settings.materials[profile.client_identity_id]
        assert mat.certificate and mat.private_key and mat.csr is None
        seen_cert.append(mat.certificate)
        return NativeObservation(AccessResult(2, (), ("192.0.2.20", 1812), bytes(16)), 0, 0, 0, 0, False, False)

    outcome3 = await engine.authentication.authenticate(pid, mac, started3["attempt_id"], exchange=fake_tls_exchange)
    assert outcome3["accepted"] is True
    assert len(seen_cert) == 1
    assert len(engine.snapshot()["authentication_sessions"]) == 1


def test_csr_subject_dn_rdn_order_uri_sans_and_override_warning():
    from cryptography.x509.oid import NameOID
    from switchlab.csr import adcs_subject_override_warning, generate_csr, validate_csr_parameters

    # Full AD Distinguished Name with duplicate DC & CN RDNs preserves root-to-leaf X.509 order.
    params = validate_csr_parameters(
        common_name="testuser",
        subject_dn="CN=testuser,CN=Users,DC=corp,DC=example",
        upn="testuser@corp.example",
        uri_sans=["tag:microsoft.com,2022-09-14:sid:S-1-5-21-1000-2000-3000-1104"],
        key_type="ec256",
    )
    gen = generate_csr(params)
    csr = x509.load_pem_x509_csr(gen.csr_pem.encode("utf-8"))
    assert csr.is_signature_valid
    assert gen.subject == "CN=testuser,CN=Users,DC=corp,DC=example"
    # Verify root-to-leaf RDN sequence (/DC=example/DC=corp/CN=Users/CN=testuser)
    rdn_pairs = [(attr.oid, attr.value) for rdn in csr.subject.rdns for attr in rdn]
    assert rdn_pairs == [
        (NameOID.DOMAIN_COMPONENT, "example"),
        (NameOID.DOMAIN_COMPONENT, "corp"),
        (NameOID.COMMON_NAME, "Users"),
        (NameOID.COMMON_NAME, "testuser"),
    ]
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    assert uris == ["tag:microsoft.com,2022-09-14:sid:S-1-5-21-1000-2000-3000-1104"]

    # Signing the CSR with its exact full AD Subject DN produces ZERO false subject_warning.
    root_key, root_cert = _make_ca("Corp Root CA")
    signed_exact = _sign_csr(gen.csr_pem, root_key, root_cert)
    assert adcs_subject_override_warning(
        issued_cert=signed_exact,
        csr_pem=gen.csr_pem,
        requested_subject=gen.subject,
    ) is None

    # Issuing a different leaf CN (e.g. service account) under CN=Users still flags the override!
    now = datetime.datetime.now(datetime.timezone.utc)
    wrong_subject_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string("CN=enroll-svc,CN=Users,DC=corp,DC=example"))
        .issuer_name(root_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(root_key, hashes.SHA256())
    )
    warn = adcs_subject_override_warning(
        issued_cert=wrong_subject_cert,
        csr_pem=gen.csr_pem,
        requested_subject=gen.subject,
    )
    assert warn is not None
    assert "CN=enroll-svc" in warn and "CN=testuser" in warn

    # Explicit one-shot override enrollment suppresses the Build-from-AD override warning.
    assert adcs_subject_override_warning(
        issued_cert=wrong_subject_cert,
        csr_pem=gen.csr_pem,
        requested_subject=gen.subject,
        enrolling_as_override=True,
    ) is None

    # Invalid RFC 4514 subject_dn and URI SANs are cleanly rejected.
    with pytest.raises(ValueError, match="RFC 4514"):
        validate_csr_parameters(common_name="testuser", subject_dn="not-a-valid-dn")
    with pytest.raises(ValueError, match="control characters"):
        validate_csr_parameters(common_name="testuser", subject_dn="CN=bad\nline,DC=corp")
    with pytest.raises(ValueError, match="Invalid URI SAN"):
        validate_csr_parameters(common_name="testuser", uri_sans=["not a uri"])


def test_suggested_eap_identity_priority_and_serialized_metadata(store):
    from switchlab.csr import (
        generate_csr,
        suggested_eap_identity,
        validate_csr_parameters,
    )

    root_key, root_cert = _make_ca("Suggested ID Root CA")

    # 1. UPN SAN wins over email, DNS, and CN.
    gen_upn = generate_csr(validate_csr_parameters(
        common_name="Alice Smith",
        upn="alice@corp.example",
        email="alice.mail@corp.example",
        dns_names=["ws-01.corp.example"],
        key_type="ec256",
    ))
    assert suggested_eap_identity(None, gen_upn.csr_pem) == "alice@corp.example"
    signed_upn = _sign_csr(gen_upn.csr_pem, root_key, root_cert)
    assert suggested_eap_identity(_pem(signed_upn)) == "alice@corp.example"

    # 2. RFC822 Email SAN wins over DNS and CN when UPN is absent.
    gen_email = generate_csr(validate_csr_parameters(
        common_name="Bob Jones",
        email="bob@corp.example",
        dns_names=["ws-02.corp.example"],
        key_type="ec256",
    ))
    signed_email = _sign_csr(gen_email.csr_pem, root_key, root_cert)
    assert suggested_eap_identity(_pem(signed_email)) == "bob@corp.example"

    # 3. DNS SAN prefixes host/ (unless already host/-prefixed).
    gen_dns = generate_csr(validate_csr_parameters(
        common_name="workstation-03.corp.example",
        dns_names=["workstation-03.corp.example"],
        key_type="ec256",
    ))
    signed_dns = _sign_csr(gen_dns.csr_pem, root_key, root_cert)
    assert suggested_eap_identity(_pem(signed_dns)) == "host/workstation-03.corp.example"

    # 4. CN-only multi-CN AD DN falls back to leaf CN (cns[-1]), preserving host/ if present.
    gen_cn = generate_csr(validate_csr_parameters(
        common_name="carol",
        subject_dn="CN=carol,CN=Users,DC=corp,DC=example",
        key_type="ec256",
    ))
    signed_cn = _sign_csr(gen_cn.csr_pem, root_key, root_cert)
    assert suggested_eap_identity(_pem(signed_cn)) == "carol"

    gen_host_cn = generate_csr(validate_csr_parameters(
        common_name="host/pc-04.corp.example",
        key_type="ec256",
    ))
    assert suggested_eap_identity(None, gen_host_cn.csr_pem) == "host/pc-04.corp.example"

    # 5. Exposed on /api/v1/state and /api/v1/topology for client materials (None for CA), zero secrets leaked.
    cfg = initial_configuration(2)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        ca_id = change(client, "/radius/materials", {
            "kind": "ca", "label": "Root CA", "certificate": _pem(root_cert),
        }).json()["id"]
        cli_id = change(client, "/radius/materials", {
            "kind": "client", "label": "Alice Cert",
            "certificate": _pem(signed_upn), "private_key": gen_upn.private_key_pem,
        }).json()["id"]
        csr_id = change(client, "/radius/materials/csr", {
            "label": "Pending Machine CSR",
            "common_name": "workstation-05.corp.example",
            "dns_names": ["workstation-05.corp.example"],
            "key_type": "ec256",
        }).json()["id"]

        for endpoint_url in ("/api/v1/state", "/api/v1/topology"):
            body = client.get(endpoint_url).json()
            mats = body["radius"]["materials"]
            assert mats[ca_id]["suggested_identity"] is None
            assert mats[cli_id]["suggested_identity"] == "alice@corp.example"
            assert mats[csr_id]["suggested_identity"] == "host/workstation-05.corp.example"
            assert "PRIVATE KEY" not in json.dumps(body)

