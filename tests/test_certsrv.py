"""End-to-end tests for Windows AD CS Web Enrollment (/certsrv) integration."""
from __future__ import annotations

import base64
import json
import ssl

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from switchlab.api import create_app
from switchlab.certsrv import (
    CertSrvConfig,
    _build_ssl_context,
    classify_certfnsh_response,
    normalize_certsrv_url,
    normalize_template_name,
)
from switchlab.csr import CsrParameters, generate_csr, public_key_spki
from switchlab.models import CertificateAuthority, Configuration, RadiusMaterial, initial_configuration
from switchlab.storage import Store, split_configuration
from mock_certsrv import MockCertSrvServer, make_ca_cert, sign_csr_with_ca
from test_api import change, sign_in
from test_management import ADMIN, VIEWER, configure, identity, use


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_url_and_template_normalization_and_validation():
    assert normalize_certsrv_url("https://ca.example.local/certsrv/") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("https://ca.example.local/certsrv/certfnsh.asp") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("https://ca.example.local/certsrv/certrqxt.asp") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("https://ca.example.local/certsrv/DEFAULT.ASP") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("https://ca.example.local") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("http://192.0.2.50:8080/pki/") == "http://192.0.2.50:8080/pki"

    # Bare FQDN / IP / IPv6 inputs adopt default_scheme cleanly.
    assert normalize_certsrv_url("ca.example.local") == "https://ca.example.local/certsrv"
    assert normalize_certsrv_url("ca.example.local:8443") == "https://ca.example.local:8443/certsrv"
    assert normalize_certsrv_url("ca.example.local:8443/custom/") == "https://ca.example.local:8443/custom"
    assert normalize_certsrv_url("192.0.2.50", default_scheme="http") == "http://192.0.2.50/certsrv"
    assert normalize_certsrv_url("[2001:db8::1]:8443", default_scheme="https") == "https://[2001:db8::1]:8443/certsrv"
    assert normalize_certsrv_url("2001:db8::1", default_scheme="http") == "http://[2001:db8::1]/certsrv"

    for bad_url in (
        "",
        "   ",
        "file:///etc/passwd",
        "file:/etc/passwd",
        "ftp://ca.example.local/certsrv",
        "javascript:alert(1)",
        "mailto:user@example.local",
        "http:ca.example.local",
        "//ca.example.local/certsrv",
        "/certsrv",
        "https://user:pass@ca.example.local/certsrv",
        "https://user@ca.example.local/certsrv",
        "user@ca.example.local",
        "https://ca.example.local/certsrv?foo=bar",
        "ca.example.local?foo=bar",
        "https://ca.example.local/certsrv#frag",
        "ca.example.local#frag",
        "https://ca.example.local/cert srv",
        "ca.example.local\\certsrv",
        "ca.example.local:",
        "ca.example.local:/certsrv",
        "ca.example.local:0",
        "ca.example.local:70000",
        "ca.example.local:abc",
        "https://",
        "https://ca.example.local:",
    ):
        with pytest.raises(ValueError):
            normalize_certsrv_url(bad_url)

    assert normalize_template_name("  WorkstationAuth  ") == "WorkstationAuth"
    assert normalize_template_name("   ") is None
    for bad_tpl in ("User:Admin", "User\r\nInject:1", "Bad\x00Name"):
        with pytest.raises(ValueError):
            normalize_template_name(bad_tpl)


def test_ca_model_bare_fqdn_scheme_and_tls_validation():
    # Bare FQDN + tls_verify='none' -> http://.../certsrv
    http_ca = CertificateAuthority(
        label="HTTP Lab CA",
        url="ca.example.local:8080",
        username="LAB\\enroll-svc",
        tls_verify="none",
    )
    assert http_ca.url == "http://ca.example.local:8080/certsrv"
    assert http_ca.tls_verify == "none"
    assert http_ca.tls_trust_id is None

    # Bare FQDN + HTTPS modes -> https://.../certsrv
    for mode, trust in (("system", None), ("insecure", None), ("trust_bundle", "ca-trust-1")):
        https_ca = CertificateAuthority(
            label=f"HTTPS {mode}",
            url="[2001:db8::1]:8443",
            username="LAB\\enroll-svc",
            tls_verify=mode,
            tls_trust_id=trust,
        )
        assert https_ca.url == "https://[2001:db8::1]:8443/certsrv"
        assert https_ca.tls_verify == mode
        assert https_ca.tls_trust_id == trust

    # Explicit https:// + tls_verify='none' MUST be rejected cleanly.
    with pytest.raises(ValidationError):
        CertificateAuthority(
            label="Bad Mismatch",
            url="https://ca.example.local/certsrv",
            username="LAB\\enroll-svc",
            tls_verify="none",
        )

    # Explicit http:// + tls_verify='trust_bundle' MUST be rejected cleanly.
    with pytest.raises(ValidationError):
        CertificateAuthority(
            label="Bad HTTP Trust",
            url="http://ca.example.local/certsrv",
            username="LAB\\enroll-svc",
            tls_verify="trust_bundle",
            tls_trust_id="ca-trust-1",
        )

    # Backward compatibility: explicit http:// with omitted/'system'/'insecure' normalizes to tls_verify='none'.
    for legacy_mode in ("system", "insecure", "none"):
        legacy = CertificateAuthority(
            label="Legacy HTTP",
            url="http://192.0.2.50/certsrv",
            username="LAB\\enroll-svc",
            tls_verify=legacy_mode,
        )
        assert legacy.url == "http://192.0.2.50/certsrv"
        assert legacy.tls_verify == "none"
        assert legacy.tls_trust_id is None


def test_locale_independent_certfnsh_classifier():
    # English issued
    assert classify_certfnsh_response('<a href="certnew.p7b?ReqID=77&amp;Enc=b64">Download</a>') == ("issued", "77", None)
    # German issued
    assert classify_certfnsh_response(
        '<script>var nDisposition = 3; var nReqId = 88;</script><p>Ausgestellt</p>'
    ) == ("issued", "88", None)
    # German pending approval (only locInfoReqID + certckpn.asp)
    assert classify_certfnsh_response(
        '<p id="locInfoReqID">Ihre Anforderungs-ID lautet 91.</p><a href="certckpn.asp">Pruefen</a>'
    ) == ("pending_approval", "91", None)
    # French / arbitrary locale pending approval with AddRequest
    assert classify_certfnsh_response(
        '<script>AddRequest(104, "En attente");</script><form action="certckpn.asp"></form>'
    ) == ("pending_approval", "104", None)
    # Denied with HRESULT
    assert classify_certfnsh_response(
        '<p id="locDenied">Verweigert 0x80094800</p>'
    ) == ("denied", None, "0x80094800")


def test_https_ntlm_cbt_tls_modes_discovery_and_trust_bundle_import(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(use_tls=True, auth_mode="ntlm", require_cbt=True) as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)

            # 1. Create CA profile with system TLS verification -> must fail TLS verify against private CA.
            create_ca = change(client, "/radius/cas", {
                "label": "Lab Enterprise CA",
                "url": mock_ca.base_url + "/certfnsh.asp",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "default_template": "WorkstationAuth",
                "tls_verify": "system",
                "timeout_seconds": 15,
            })
            assert create_ca.status_code == 200, create_ca.text
            ca_id = create_ca.json()["id"]
            assert create_ca.json()["ca"]["url"] == mock_ca.base_url
            assert create_ca.json()["ca"]["has_password"] is True
            assert mock_ca.password not in create_ca.text

            fail_sys = client.post("/api/v1/radius/cas/test", json={"ca_id": ca_id})
            assert fail_sys.status_code == 502
            assert "TLS certificate verification failed" in fail_sys.json()["detail"]
            assert "OpenSSL:" in fail_sys.json()["detail"]

            # 2. Switch to insecure mode -> NTLMv2 + strict RFC 5929 CBT over HTTPS succeeds!
            upd_insec = change(client, "/radius/cas", {
                "id": ca_id,
                "tls_verify": "insecure",
            })
            assert upd_insec.status_code == 200, upd_insec.text
            # Editing without sending password MUST preserve existing password!
            assert upd_insec.json()["ca"]["has_password"] is True

            test_res = change(client, "/radius/cas/test", {
                "ca_id": ca_id,
                "import_trust_bundle": True,
                "trust_bundle_label": "Lab AD CS Chain",
            })
            assert test_res.status_code == 200, test_res.text
            body = test_res.json()
            assert body["ok"] is True
            assert body["ca_type"] == "enterprise"
            assert [t["id"] for t in body["templates"]] == ["User", "Machine", "WorkstationAuth"]
            assert body["ca_certificate"]["chain_length"] == 2
            assert "CN=Lab Issuing CA" in body["ca_certificate"]["subject"]
            assert body["tls_peer"] is not None
            assert body["tls_peer"]["self_signed"] is False
            assert body["tls_peer"]["issued_by_ca"] is True
            assert body["tls_peer"]["matches_host"] is True
            assert body["imported_material"]["created"] is True
            assert body["imported_material"]["label"] == "Lab AD CS Chain"
            trust_id = body["imported_material"]["id"]
            assert mock_ca.ntlm_handshakes >= 1

            # Re-importing the exact same CA bundle deduplicates cleanly instead of creating duplicates.
            test_dup = change(client, "/radius/cas/test", {
                "ca_id": ca_id,
                "import_trust_bundle": True,
            })
            assert test_dup.status_code == 200, test_dup.text
            assert test_dup.json()["imported_material"]["created"] is False
            assert test_dup.json()["imported_material"]["id"] == trust_id

            # 3. Switch CA profile to trust_bundle using the imported CA chain -> strict HTTPS verification passes!
            upd_trust = change(client, "/radius/cas", {
                "id": ca_id,
                "tls_verify": "trust_bundle",
                "tls_trust_id": trust_id,
            })
            assert upd_trust.status_code == 200, upd_trust.text

            verified_test = client.post("/api/v1/radius/cas/test", json={"ca_id": ca_id})
            assert verified_test.status_code == 200, verified_test.text
            assert verified_test.json()["ca_type"] == "enterprise"

            # 4. Deleting a CA trust bundle referenced by a CA profile's tls_trust_id is blocked (422).
            del_blocked = change(client, f"/radius/materials/{trust_id}", method="DELETE")
            assert del_blocked.status_code == 422

            # 5. One-step Generate & Enroll over verified HTTPS + NTLMv2 + CBT -> installs ordered 3-cert chain!
            enrolled = change(client, "/radius/materials/enroll", {
                "label": "workstation-01 auto",
                "common_name": "workstation-01.corp.example",
                "key_type": "ec256",
                "dns_names": ["workstation-01.corp.example"],
                "ca_id": ca_id,
            })
            assert enrolled.status_code == 200, enrolled.text
            ebody = enrolled.json()
            assert ebody["status"] == "ready"
            assert ebody["enrollment_status"] == "issued"
            assert ebody["chain_length"] == 3
            assert "PRIVATE KEY" not in enrolled.text
            assert mock_ca.password not in enrolled.text

            # Verify stored chain is ordered leaf-first and leaf public key matches stored private key!
            stored = client.app.state.topology.materials[ebody["id"]]
            assert stored.csr is None
            assert stored.enrollment_status is None
            assert stored.enrollment_request_id is None
            chain = x509.load_pem_x509_certificates(stored.certificate.encode("ascii"))
            assert len(chain) == 3
            assert chain[0].subject.rfc4514_string() == "CN=workstation-01.corp.example"
            assert chain[1].subject.rfc4514_string() == "CN=Lab Issuing CA"
            assert chain[2].subject.rfc4514_string() == "CN=Lab Root CA"
            priv = serialization.load_pem_private_key(stored.private_key.encode("ascii"), None)
            assert public_key_spki(priv.public_key()) == public_key_spki(chain[0].public_key())


def test_basic_auth_standalone_ca_renewal_and_cer_fallback(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(
        use_tls=False,
        auth_mode="basic",
        enterprise=False,
        renewal_index=2,
        p7b_available=False,
    ) as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)

            # Test unsaved draft via Basic auth first!
            draft = client.post("/api/v1/radius/cas/test", json={
                "url": mock_ca.base_url,
                "auth_mode": "basic",
                "username": "enroll-svc",
                "password": mock_ca.password,
                "tls_verify": "system",
            })
            assert draft.status_code == 200, draft.text
            assert draft.json()["ca_type"] == "standalone"
            assert draft.json()["templates"] == []
            assert draft.json()["ca_certificate"]["chain_length"] == 1
            assert mock_ca.basic_auth_hits >= 1

            # Wrong auth mode (NTLM against Basic-only server) returns actionable error!
            wrong_mode = client.post("/api/v1/radius/cas/test", json={
                "url": mock_ca.base_url,
                "auth_mode": "ntlm",
                "username": "enroll-svc",
                "password": mock_ca.password,
            })
            assert wrong_mode.status_code == 502
            assert "does not advertise NTLM" in wrong_mode.json()["detail"]

            # Save Basic Standalone CA and enroll with .cer fallback!
            ca_id = change(client, "/radius/cas", {
                "label": "Standalone CA",
                "url": mock_ca.base_url,
                "auth_mode": "basic",
                "username": "enroll-svc",
                "password": mock_ca.password,
            }).json()["id"]

            enrolled = change(client, "/radius/materials/enroll", {
                "label": "standalone-client",
                "common_name": "standalone-client.corp.example",
                "key_type": "ec256",
                "ca_id": ca_id,
            })
            assert enrolled.status_code == 200, enrolled.text
            assert enrolled.json()["status"] == "ready"
            assert enrolled.json()["chain_length"] == 1


@pytest.mark.parametrize("locale", ["en", "de"])
def test_pending_approval_and_check_fetch_and_supplicant_reauth(store, locale):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(
        use_tls=False,
        auth_mode="ntlm",
        locale=locale,
        default_disposition="pending",
    ) as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)

            ca_id = change(client, "/radius/cas", {
                "label": f"Pending CA ({locale})",
                "url": mock_ca.base_url,
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "default_template": "User",
            }).json()["id"]

            # Import CA trust bundle so we can wire an EAP-TLS endpoint to the pending CSR.
            trust_id = change(client, "/radius/cas/test", {
                "ca_id": ca_id,
                "import_trust_bundle": True,
            }).json()["imported_material"]["id"]

            # 1. Generate & Enroll -> held in Pending CA Manager Approval!
            pending = change(client, "/radius/materials/enroll", {
                "label": f"alice-{locale}",
                "common_name": "alice",
                "upn": "alice@corp.example",
                "key_type": "ec256",
                "ca_id": ca_id,
                "template": "User",
            })
            assert pending.status_code == 200, pending.text
            pbody = pending.json()
            mat_id = pbody["id"]
            req_id = pbody["enrollment_request_id"]
            assert pbody["status"] == "pending_csr"
            assert pbody["enrollment_status"] == "pending_approval"
            assert req_id and req_id.isdigit()
            assert pbody["enrollment_ca_id"] == ca_id
            assert pbody["enrollment_template"] == "User"

            # Wire an endpoint on an auto port to this pending CSR and confirm pending status invalidates on approval.
            ep_id = change(client, "/endpoints", {
                "name": "alice-laptop",
                "sources": [{"mac": "02:00:00:00:00:71"}],
            }).json()["id"]
            st = client.get("/api/v1/state").json()
            src_id = st["endpoints"][ep_id]["sources"][0]["id"]
            port_id = next(iter(st["ports"]))
            assert change(client, f"/ports/{port_id}", {
                "authentication": {
                    "control": "auto",
                    "method": "dot1x-mab",
                    "host_mode": "single-host",
                    "fallback_no_supplicant": True,
                    "fallback_reject": False,
                },
            }, method="PATCH").status_code == 200
            assert change(client, f"/endpoints/{ep_id}/attachment", {"port_id": port_id}, method="PUT").status_code == 200
            assert change(client, f"/endpoints/{ep_id}/supplicant", {
                "source_id": src_id,
                "profile": {
                    "method": "tls",
                    "identity": "alice@corp.example",
                    "trust_id": trust_id,
                    "client_identity_id": mat_id,
                },
            }).status_code == 200
            eng = client.app.state.topology.get_engine()
            ctx_before = eng.state.authentication_context(port_id, "02:00:00:00:00:71")
            assert ctx_before is not None
            eng.state.radius_status[(port_id, "02:00:00:00:00:71")] = {
                "status": "failed",
                "reason": "Client certificate pending CSR",
                "_context": ctx_before,
                "retry_at_ms": eng.state.sim_ms + 60000,
            }

            # 2. Check / Fetch while still pending -> returns pending_approval without bumping revision or losing state!
            rev_before = client.get("/api/v1/state").json()["configuration_revision"]
            still = change(client, f"/radius/materials/{mat_id}/check-enrollment", {})
            assert still.status_code == 200, still.text
            assert still.json()["enrollment_status"] == "pending_approval"
            assert still.json()["enrollment_request_id"] == req_id
            assert client.get("/api/v1/state").json()["configuration_revision"] == rev_before

            # 3. CA Administrator approves the request -> Check / Fetch installs full chain & invalidates stale auth!
            mock_ca.approve(req_id)
            fetched = change(client, f"/radius/materials/{mat_id}/check-enrollment", {})
            assert fetched.status_code == 200, fetched.text
            fbody = fetched.json()
            assert fbody["status"] == "ready"
            assert fbody["chain_length"] == 3

            mat_state = client.get("/api/v1/state").json()["radius"]["materials"][mat_id]
            assert mat_state["status"] == "ready"
            assert mat_state["has_certificate"] is True
            assert mat_state["has_csr"] is False
            assert mat_state["enrollment_status"] is None
            assert mat_state["enrollment_request_id"] is None
            ctx_after = eng.state.authentication_context(port_id, "02:00:00:00:00:71")
            assert ctx_after is not None and ctx_after != ctx_before
            rs = eng.state.radius_status[(port_id, "02:00:00:00:00:71")]
            assert rs["status"] == "invalidated" or (
                rs.get("reason") != "Client certificate pending CSR" and rs.get("_context") != ctx_before
            )


def test_enroll_existing_pending_csr_denied_hresults_and_key_mismatch(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(use_tls=False, auth_mode="ntlm", locale="de") as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)
            ca_id = change(client, "/radius/cas", {
                "label": "Enterprise CA",
                "url": mock_ca.base_url,
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
            }).json()["id"]

            # Unknown template -> 502 with 0x80094800 message and NO orphan CSR created!
            before_count = len(client.get("/api/v1/radius/materials").json()["data"])
            bad_tpl = change(client, "/radius/materials/enroll", {
                "label": "orphan-check",
                "common_name": "orphan.corp.example",
                "key_type": "ec256",
                "ca_id": ca_id,
                "template": "DoesNotExist",
            })
            assert bad_tpl.status_code == 502
            assert "0x80094800" in bad_tpl.json()["detail"]
            assert len(client.get("/api/v1/radius/materials").json()["data"]) == before_count

            # Create manual pending CSR first, then enroll existing CSR via CA!
            csr_res = change(client, "/radius/materials/csr", {
                "label": "manual-then-auto",
                "common_name": "host-02.corp.example",
                "key_type": "ec256",
            }).json()
            mat_id = csr_res["id"]

            # Test key mismatch guard when CA returns cert for a different key.
            mock_ca.return_wrong_key = True
            mismatch = change(client, f"/radius/materials/{mat_id}/enroll", {
                "ca_id": ca_id,
                "template": "Machine",
            })
            assert mismatch.status_code == 502
            assert "does not match" in mismatch.json()["detail"]
            # Pending CSR must still be intact!
            assert client.get("/api/v1/radius/materials").json()["data"][mat_id]["status"] == "pending_csr"

            # Now issue cleanly!
            mock_ca.return_wrong_key = False
            ok = change(client, f"/radius/materials/{mat_id}/enroll", {
                "ca_id": ca_id,
                "template": "Machine",
            })
            assert ok.status_code == 200, ok.text
            assert ok.json()["status"] == "ready"
            assert ok.json()["chain_length"] == 3

            # Test denied pending request on check-enrollment.
            mock_ca.default_disposition = "pending"
            p2 = change(client, "/radius/materials/enroll", {
                "label": "will-be-denied",
                "common_name": "denied.corp.example",
                "key_type": "ec256",
                "ca_id": ca_id,
                "template": "User",
            }).json()
            mock_ca.deny(p2["enrollment_request_id"], "0x80094011")
            denied_chk = change(client, f"/radius/materials/{p2['id']}/check-enrollment", {})
            assert denied_chk.status_code == 502
            assert "0x80094011" in denied_chk.json()["detail"]


def test_prompt_on_enroll_password_redaction_export_persistence_and_ca_delete(tmp_path):
    db_path = str(tmp_path / "ca-persist.db")
    key = Fernet.generate_key()
    one_shot_secret = "OneShotSecret!777"
    saved_secret = "SavedSecret!888"

    with MockCertSrvServer(
        use_tls=False,
        auth_mode="ntlm",
        password=one_shot_secret,
        default_disposition="pending",
    ) as mock_ca:
        store1 = Store(db_path, key)
        try:
            cfg = initial_configuration(2)
            cfg.paused = True
            with TestClient(create_app(store1, cfg)) as client1:
                admin = identity(client1, setup=True)
                use(client1, admin)
                configure(client1)
                viewer = identity(client1, "local-viewer", VIEWER)

                # Create CA in prompt-on-enroll mode (no saved password).
                use(client1, admin)
                ca_res = change(client1, "/radius/cas", {
                    "label": "Prompted CA",
                    "url": mock_ca.base_url,
                    "auth_mode": "ntlm",
                    "username": "LAB\\enroll-svc",
                })
                assert ca_res.status_code == 200, ca_res.text
                ca_id = ca_res.json()["id"]
                assert ca_res.json()["ca"]["has_password"] is False

                # Enrolling without password fails cleanly (422).
                no_pw = change(client1, "/radius/materials/enroll", {
                    "label": "prompt-cert",
                    "common_name": "prompt-cert.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                })
                assert no_pw.status_code == 422

                # Enrolling with one-shot password succeeds AND never persists the password!
                with_pw = change(client1, "/radius/materials/enroll", {
                    "label": "prompt-cert",
                    "common_name": "prompt-cert.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "password": one_shot_secret,
                })
                assert with_pw.status_code == 200, with_pw.text
                mat_id = with_pw.json()["id"]
                req_id = with_pw.json()["enrollment_request_id"]

                # Create second CA with a saved password, then verify clear_password works too.
                ca2_id = change(client1, "/radius/cas", {
                    "label": "Saved CA",
                    "url": mock_ca.base_url,
                    "auth_mode": "ntlm",
                    "username": "LAB\\enroll-svc",
                    "password": saved_secret,
                }).json()["id"]

                # Verify NO secret appears in GET /state, /topology, /radius/cas, or /scenarios/export (admin & viewer).
                for creds in (admin, viewer):
                    use(client1, creds)
                    for path in ("/api/v1/state", "/api/v1/topology", "/api/v1/radius/cas", "/api/v1/scenarios/export"):
                        resp = client1.get(path)
                        assert resp.status_code == 200, (path, resp.text)
                        assert one_shot_secret not in resp.text
                        assert saved_secret not in resp.text
                        if path != "/api/v1/scenarios/export":
                            cas = (
                                resp.json()["data"]
                                if path == "/api/v1/radius/cas"
                                else resp.json()["radius"]["certificate_authorities"]
                            )
                            assert cas[ca_id]["has_password"] is False
                            assert cas[ca2_id]["has_password"] is True
                            assert "password" not in cas[ca_id] and "password" not in cas[ca2_id]

                # Viewer is denied all CA write/test endpoints (403).
                use(client1, viewer)
                assert client1.post("/api/v1/radius/cas/test", json={"ca_id": ca_id}).status_code == 403
                assert client1.post("/api/v1/radius/cas", json={"label": "x", "url": mock_ca.base_url, "username": "u", "expected_configuration_revision": 1}).status_code == 403

                # Confirm prompt-mode CA has password=None in encrypted SQLite catalog too.
                raw_cat = store1.get("lab_catalog")
                assert raw_cat["certificate_authorities"][ca_id]["password"] is None
                assert raw_cat["certificate_authorities"][ca2_id]["password"] == saved_secret

                # Clear saved password on ca2 cleanly.
                use(client1, admin)
                cleared = change(client1, "/radius/cas", {"id": ca2_id, "clear_password": True})
                assert cleared.status_code == 200
                assert cleared.json()["ca"]["has_password"] is False
        finally:
            store1.close()

        # Restart from disk: CA profile + pending_approval ReqID persist cleanly, and Check/Fetch works!
        mock_ca.approve(req_id)
        store2 = Store(db_path, key)
        try:
            with TestClient(create_app(store2)) as client2:
                admin2 = identity(client2, "local-admin", ADMIN)
                use(client2, admin2)
                st2 = client2.get("/api/v1/state").json()
                assert ca_id in st2["radius"]["certificate_authorities"]
                assert st2["radius"]["materials"][mat_id]["enrollment_request_id"] == req_id
                assert st2["radius"]["materials"][mat_id]["enrollment_status"] == "pending_approval"

                fetched = change(client2, f"/radius/materials/{mat_id}/check-enrollment", {
                    "password": one_shot_secret,
                })
                assert fetched.status_code == 200, fetched.text
                assert fetched.json()["status"] == "ready"

                # Deleting a CA referenced by a pending_approval CSR clears enrollment_ca_id without breaking the CSR.
                p3 = change(client2, "/radius/materials/enroll", {
                    "label": "survives-ca-delete",
                    "common_name": "survive.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "password": one_shot_secret,
                }).json()
                del_ca = change(client2, f"/radius/cas/{ca_id}", method="DELETE")
                assert del_ca.status_code == 200, del_ca.text
                st3 = client2.get("/api/v1/state").json()
                assert ca_id not in st3["radius"]["certificate_authorities"]
                m3 = st3["radius"]["materials"][p3["id"]]
                assert m3["enrollment_ca_id"] is None
                assert m3["enrollment_request_id"] == p3["enrollment_request_id"]
                assert m3["enrollment_status"] == "pending_approval"
        finally:
            store2.close()


def test_manual_p7b_pem_and_der_upload_orders_leaf_first(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    root_key, root_cert = make_ca_cert("Manual Root CA")
    inter_key, inter_cert = make_ca_cert("Manual Sub CA", issuer_key=root_key, issuer_cert=root_cert)

    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)

        # 1. Manual PEM PKCS#7 (.p7b) upload with CA certs placed BEFORE leaf.
        csr1 = change(client, "/radius/materials/csr", {
            "label": "manual-p7b-pem",
            "common_name": "p7b-pem.corp.example",
            "key_type": "ec256",
        }).json()
        leaf1 = sign_csr_with_ca(csr1["csr"], inter_key, inter_cert)
        p7b_pem = pkcs7.serialize_certificates(
            [root_cert, inter_cert, leaf1], serialization.Encoding.PEM
        ).decode("ascii")
        comp1 = change(client, f"/radius/materials/{csr1['id']}/certificate", {
            "certificate": p7b_pem,
        })
        assert comp1.status_code == 200, comp1.text
        assert comp1.json()["status"] == "ready"
        assert comp1.json()["chain_length"] == 3
        c1 = x509.load_pem_x509_certificates(
            client.app.state.topology.materials[csr1["id"]].certificate.encode("ascii")
        )
        assert c1[0].subject.rfc4514_string() == "CN=p7b-pem.corp.example"
        assert c1[1].subject.rfc4514_string() == "CN=Manual Sub CA"
        assert c1[2].subject.rfc4514_string() == "CN=Manual Root CA"

        # 2. Manual binary DER PKCS#7 (.p7b) upload with CA certs placed BEFORE leaf.
        csr2 = change(client, "/radius/materials/csr", {
            "label": "manual-p7b-der",
            "common_name": "p7b-der.corp.example",
            "key_type": "ec256",
        }).json()
        leaf2 = sign_csr_with_ca(csr2["csr"], inter_key, inter_cert)
        p7b_der = pkcs7.serialize_certificates(
            [root_cert, inter_cert, leaf2], serialization.Encoding.DER
        )
        comp2 = change(client, f"/radius/materials/{csr2['id']}/certificate", {
            "certificate_der": base64.b64encode(p7b_der).decode("ascii"),
        })
        assert comp2.status_code == 200, comp2.text
        assert comp2.json()["status"] == "ready"
        assert comp2.json()["chain_length"] == 3
        c2 = x509.load_pem_x509_certificates(
            client.app.state.topology.materials[csr2["id"]].certificate.encode("ascii")
        )
        assert c2[0].subject.rfc4514_string() == "CN=p7b-der.corp.example"


def test_legacy_v5_and_v2_db_without_ca_fields_loads_cleanly(tmp_path):
    db_path = str(tmp_path / "legacy-no-ca.db")
    key = Fernet.generate_key()
    root_key, root_cert = make_ca_cert("Pre-CA Root")
    cfg = initial_configuration(2)
    ca_mat = RadiusMaterial(label="Pre-CA Root", kind="ca", certificate=_pem(root_cert))
    cfg.radius.materials[ca_mat.id] = ca_mat
    lab, startup = split_configuration(cfg)
    # Simulate a pre-CA database lacking certificate_authorities and enrollment_* keys.
    lab["radius"].pop("certificate_authorities", None)
    for mat in lab["radius"]["materials"].values():
        for field in ("enrollment_ca_id", "enrollment_request_id", "enrollment_template", "enrollment_status"):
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
        assert loaded.radius.certificate_authorities == {}
        assert loaded.radius.materials[ca_mat.id].enrollment_status is None
    finally:
        store.close()


def test_legacy_http_db_record_normalizes_to_tls_verify_none(tmp_path):
    db_path = str(tmp_path / "legacy-http-ca.db")
    key = Fernet.generate_key()
    cfg = initial_configuration(2)
    lab, startup = split_configuration(cfg)
    lab["radius"]["certificate_authorities"] = {
        "ca-legacy-http": {
            "id": "ca-legacy-http",
            "label": "Legacy HTTP CA",
            "kind": "adcs_certsrv",
            "url": "http://192.0.2.50/certsrv",
            "auth_mode": "ntlm",
            "username": "LAB\\enroll-svc",
            "password": None,
            "default_template": None,
            "tls_verify": "system",
            "tls_trust_id": None,
            "timeout_seconds": 15.0,
        }
    }
    store = Store(db_path, key)
    try:
        with store.transaction():
            store.put("configuration_format", 2)
            store.put("lab_configuration", lab)
            store.put("startup_configuration", startup)
            store.put("startup_revision", 1)
        loaded = store.load()
        ca = loaded.radius.certificate_authorities["ca-legacy-http"]
        assert ca.url == "http://192.0.2.50/certsrv"
        assert ca.tls_verify == "none"
        assert ca.tls_trust_id is None
    finally:
        store.close()


def test_bare_host_http_enrollment_and_api_mismatch_rejections(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(use_tls=False, auth_mode="ntlm") as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)
            bare_host = f"127.0.0.1:{mock_ca.port}"

            # 1. Explicit https:// + tls_verify='none' -> 422
            bad_https = change(client, "/radius/cas", {
                "label": "Bad Mismatch",
                "url": f"https://{bare_host}/certsrv",
                "username": "LAB\\enroll-svc",
                "tls_verify": "none",
            })
            assert bad_https.status_code == 422

            # 2. Explicit http:// + tls_verify='trust_bundle' -> 422
            bad_http_trust = change(client, "/radius/cas", {
                "label": "Bad HTTP Trust",
                "url": f"http://{bare_host}/certsrv",
                "username": "LAB\\enroll-svc",
                "tls_verify": "trust_bundle",
                "tls_trust_id": "missing-id",
            })
            assert bad_http_trust.status_code == 422

            # 3. Bare host + HTTPS mode against plain HTTP server -> actionable plain-HTTP TLS error with OpenSSL reason!
            wrong_tls = client.post("/api/v1/radius/cas/test", json={
                "url": bare_host,
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "tls_verify": "insecure",
            })
            assert wrong_tls.status_code == 502
            detail = wrong_tls.json()["detail"]
            assert "did not speak TLS" in detail
            assert "OpenSSL:" in detail

            # 4. Bare host + tls_verify='none' -> resolves to http://.../certsrv, tls_peer is None, enrolls cleanly!
            created = change(client, "/radius/cas", {
                "label": "HTTP Lab CA",
                "url": bare_host,
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "default_template": "Machine",
                "tls_verify": "none",
            })
            assert created.status_code == 200, created.text
            ca_data = created.json()["ca"]
            assert ca_data["url"] == f"http://{bare_host}/certsrv"
            assert ca_data["tls_verify"] == "none"

            tested = client.post("/api/v1/radius/cas/test", json={"ca_id": ca_data["id"]})
            assert tested.status_code == 200, tested.text
            assert tested.json()["tls_peer"] is None

            enrolled = change(client, "/radius/materials/enroll", {
                "label": "http-host-01",
                "common_name": "http-host-01.corp.example",
                "key_type": "ec256",
                "ca_id": ca_data["id"],
            })
            assert enrolled.status_code == 200, enrolled.text
            assert enrolled.json()["status"] == "ready"
            assert enrolled.json()["subject_warning"] is None


def test_verify_x509_strict_cleared_for_legacy_adcs_ca_and_tls_diagnostics(store, monkeypatch):
    # Simulate Python 3.13 default where ssl.create_default_context enables VERIFY_X509_STRICT.
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    real_create_default_context = ssl.create_default_context

    def py313_default_context(*args, **kwargs):
        ctx = real_create_default_context(*args, **kwargs)
        ctx.verify_flags |= strict_flag
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", py313_default_context)

    cfg = initial_configuration(2)
    cfg.paused = True
    # Legacy AD CS CA omits AKI and uses non-critical BasicConstraints (which VERIFY_X509_STRICT rejects!).
    with MockCertSrvServer(use_tls=True, auth_mode="ntlm", legacy_adcs_ca=True) as mock_ca:
        # Confirm our helper clears VERIFY_X509_STRICT while keeping hostname & cert verification intact.
        trust_ctx = _build_ssl_context(
            CertSrvConfig(
                url=mock_ca.base_url,
                auth_mode="ntlm",
                username="LAB\\enroll-svc",
                password=mock_ca.password,
                tls_verify="trust_bundle",
                tls_trust_pem=mock_ca.ca_chain_pem,
            )
        )
        assert (trust_ctx.verify_flags & strict_flag) == 0
        assert trust_ctx.check_hostname is True
        assert trust_ctx.verify_mode == ssl.CERT_REQUIRED

        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)
            bare_host = f"127.0.0.1:{mock_ca.port}"
            ca_id = change(client, "/radius/cas", {
                "label": "Legacy AD CS",
                "url": bare_host,
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "tls_verify": "insecure",
            }).json()["id"]

            imp = change(client, "/radius/cas/test", {
                "ca_id": ca_id,
                "import_trust_bundle": True,
            })
            assert imp.status_code == 200, imp.text
            trust_id = imp.json()["imported_material"]["id"]

            # Switch to trust_bundle -> MUST succeed even with Python 3.13 VERIFY_X509_STRICT simulated!
            upd = change(client, "/radius/cas", {
                "id": ca_id,
                "tls_verify": "trust_bundle",
                "tls_trust_id": trust_id,
            })
            assert upd.status_code == 200, upd.text
            verified = client.post("/api/v1/radius/cas/test", json={"ca_id": ca_id})
            assert verified.status_code == 200, verified.text
            assert verified.json()["tls_peer"]["issued_by_ca"] is True
            assert verified.json()["tls_peer"]["matches_host"] is True


def test_tls_peer_self_signed_and_san_mismatch_diagnostics(store):
    cfg = initial_configuration(2)
    cfg.paused = True

    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)

        # 1. Self-signed IIS cert not issued by AD CS CA
        with MockCertSrvServer(use_tls=True, auth_mode="ntlm", self_signed_tls=True) as mock_ss:
            res = client.post("/api/v1/radius/cas/test", json={
                "url": f"127.0.0.1:{mock_ss.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ss.password,
                "tls_verify": "insecure",
            })
            assert res.status_code == 200, res.text
            peer = res.json()["tls_peer"]
            assert peer["self_signed"] is True
            assert peer["issued_by_ca"] is False
            assert peer["matches_host"] is True

            # Importing the CA and verifying HTTPS against the self-signed IIS cert surfaces the exact OpenSSL error!
            imp = change(client, "/radius/cas/test", {
                "url": f"127.0.0.1:{mock_ss.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ss.password,
                "tls_verify": "insecure",
                "import_trust_bundle": True,
            })
            trust_id = imp.json()["imported_material"]["id"]
            fail = client.post("/api/v1/radius/cas/test", json={
                "url": f"127.0.0.1:{mock_ss.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ss.password,
                "tls_verify": "trust_bundle",
                "tls_trust_id": trust_id,
            })
            assert fail.status_code == 502
            assert "self-signed" in fail.json()["detail"].lower()
            assert "OpenSSL:" in fail.json()["detail"]

        # 2. AD CS-issued IIS cert whose SAN does not match the target host/IP
        with MockCertSrvServer(
            use_tls=True,
            auth_mode="ntlm",
            tls_dns_name="other-ca.example.local",
            tls_ip="192.0.2.99",
        ) as mock_san:
            imp = change(client, "/radius/cas/test", {
                "url": f"127.0.0.1:{mock_san.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_san.password,
                "tls_verify": "insecure",
                "import_trust_bundle": True,
            })
            assert imp.status_code == 200, imp.text
            peer = imp.json()["tls_peer"]
            assert peer["self_signed"] is False
            assert peer["issued_by_ca"] is True
            assert peer["matches_host"] is False
            assert peer["san_dns"] == ["other-ca.example.local"]
            assert peer["san_ips"] == ["192.0.2.99"]

            trust_id = imp.json()["imported_material"]["id"]
            mismatch = client.post("/api/v1/radius/cas/test", json={
                "url": f"127.0.0.1:{mock_san.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_san.password,
                "tls_verify": "trust_bundle",
                "tls_trust_id": trust_id,
            })
            assert mismatch.status_code == 502
            detail = mismatch.json()["detail"]
            assert "does not match" in detail
            assert "OpenSSL:" in detail


def test_adcs_subject_override_records_actual_subject_and_warns(store):
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(
        use_tls=False,
        auth_mode="ntlm",
        override_subject_cn="enroll-svc",
    ) as mock_ca:
        with TestClient(create_app(store, cfg)) as client:
            sign_in(client, store)
            ca_id = change(client, "/radius/cas", {
                "label": "AD-Built Subject CA",
                "url": f"127.0.0.1:{mock_ca.port}",
                "auth_mode": "ntlm",
                "username": "LAB\\enroll-svc",
                "password": mock_ca.password,
                "default_template": "User",
                "tls_verify": "none",
            }).json()["id"]

            # 1. One-step Generate & Enroll: AD CS overrides CN=alice -> CN=enroll-svc
            enrolled = change(client, "/radius/materials/enroll", {
                "label": "alice-cert",
                "common_name": "alice",
                "upn": "alice@corp.example",
                "key_type": "ec256",
                "ca_id": ca_id,
            })
            assert enrolled.status_code == 200, enrolled.text
            ebody = enrolled.json()
            assert ebody["subject"] == "CN=enroll-svc"
            assert ebody["subject_warning"] is not None
            assert "CN=enroll-svc" in ebody["subject_warning"]
            assert "CN=alice" in ebody["subject_warning"]
            assert "Supply in the request" in ebody["subject_warning"]
            # Stored material metadata MUST show actual signed subject, not ignored requested subject!
            st = client.get("/api/v1/state").json()
            assert st["radius"]["materials"][ebody["id"]]["csr_subject"] == "CN=enroll-svc"

            # 2. Existing pending CSR -> Enroll with CA also updates subject and warns!
            csr_id = change(client, "/radius/materials/csr", {
                "label": "bob-cert",
                "common_name": "bob",
                "key_type": "ec256",
            }).json()["id"]
            enr2 = change(client, f"/radius/materials/{csr_id}/enroll", {
                "ca_id": ca_id,
                "template": "User",
            })
            assert enr2.status_code == 200, enr2.text
            assert enr2.json()["subject"] == "CN=enroll-svc"
            assert "CN=bob" in (enr2.json()["subject_warning"] or "")
            assert client.get("/api/v1/state").json()["radius"]["materials"][csr_id]["csr_subject"] == "CN=enroll-svc"

            # 3. Pending approval -> Check / Fetch also updates subject and warns!
            mock_ca.default_disposition = "pending"
            pend = change(client, "/radius/materials/enroll", {
                "label": "carol-cert",
                "common_name": "carol",
                "key_type": "ec256",
                "ca_id": ca_id,
            }).json()
            mock_ca.approve(pend["enrollment_request_id"])
            chk = change(client, f"/radius/materials/{pend['id']}/check-enrollment", {})
            assert chk.status_code == 200, chk.text
            assert chk.json()["subject"] == "CN=enroll-svc"
            assert "CN=carol" in (chk.json()["subject_warning"] or "")
            assert client.get("/api/v1/state").json()["radius"]["materials"][pend["id"]]["csr_subject"] == "CN=enroll-svc"
