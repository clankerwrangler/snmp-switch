"""End-to-end tests for Native Windows AD CS (MS-ICPR over SMB2/DCE-RPC + AD LDAPv3)."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from switchlab.adcs_ldap import AdcsLdapConfig, discover_adcs_via_ldap_sync
from switchlab.adcs_rpc import (
    AdcsRpcConfig,
    AdcsRpcError,
    _SmbNamedPipeTransport,
    _smb_unc_host,
    decode_cert_server_response,
    encode_cert_server_request,
    fetch_issued as adcs_rpc_fetch_issued,
    normalize_adcs_rpc_url,
    normalize_ca_name,
    normalize_ldap_host_input,
    parse_adcs_rpc_host_port,
    submit_csr as adcs_rpc_submit_csr,
    test_connection as adcs_rpc_test_connection,
)
from switchlab.api import create_app
from switchlab.certsrv import (
    derive_ad_domain_from_cert_pem,
    derive_ad_domain_from_dn,
    derive_ad_domain_from_hostname,
    derive_ad_domain_from_username,
)
from switchlab.csr import CsrParameters, generate_csr, private_key_spki, public_key_spki
from switchlab.models import CertificateAuthority, Configuration, initial_configuration
from switchlab.storage import Store, compose_configuration, split_configuration
from mock_adcs_rpc import MockAdcsNativeSuite, make_ad_ca_cert
from mock_certsrv import MockCertSrvServer
from test_api import change, sign_in
from test_management import ADMIN, VIEWER, configure, identity, use


def test_adcs_rpc_normalization_and_model_validation():
    assert normalize_adcs_rpc_url("ca.corp.example") == "adcs://ca.corp.example"
    assert normalize_adcs_rpc_url("ca.corp.example:445") == "adcs://ca.corp.example"
    assert normalize_adcs_rpc_url("192.0.2.50:4450") == "adcs://192.0.2.50:4450"
    assert normalize_adcs_rpc_url("adcs://ca.corp.example:4450") == "adcs://ca.corp.example:4450"
    assert normalize_adcs_rpc_url("2001:db8::50") == "adcs://[2001:db8::50]"
    assert normalize_adcs_rpc_url("[2001:db8::50]:4450") == "adcs://[2001:db8::50]:4450"
    assert parse_adcs_rpc_host_port("adcs://ca.corp.example") == ("ca.corp.example", 445)
    assert parse_adcs_rpc_host_port("adcs://192.0.2.50:4450") == ("192.0.2.50", 4450)

    for bad in (
        "",
        "   ",
        "https://ca.corp.example/certsrv",
        "http://ca.corp.example",
        "ca.corp.example/path",
        "user:pass@ca.corp.example",
        "ca.corp.example:0",
        "ca.corp.example:99999",
        "ca.corp.example?x=1",
        "ca\\corp",
    ):
        with pytest.raises(ValueError):
            normalize_adcs_rpc_url(bad)

    assert normalize_ldap_host_input(None) == (None, None, None)
    assert normalize_ldap_host_input("dc01.corp.example") == ("dc01.corp.example", None, None)
    assert normalize_ldap_host_input("ldaps://dc01.corp.example:6360") == ("dc01.corp.example", 6360, "ldaps")
    assert normalize_ldap_host_input("ldap://dc01.corp.example:3890") == ("dc01.corp.example", 3890, "sasl")
    assert normalize_ca_name("  corp-DC01-CA ") == "corp-DC01-CA"
    assert normalize_ca_name("dc01.corp.example\\corp-DC01-CA") == "corp-DC01-CA"
    assert normalize_ca_name("   ") is None
    with pytest.raises(ValueError):
        normalize_ca_name("bad\\")

    # Default adcs_rpc -> SASL LDAP (no TLS needed)
    ca = CertificateAuthority(
        label="Native Lab CA",
        kind="adcs_rpc",
        url="ca.corp.example",
        username="LAB\\enroll-svc",
    )
    assert ca.url == "adcs://ca.corp.example"
    assert ca.ldap_transport == "sasl"
    assert ca.tls_verify == "none"
    assert ca.tls_trust_id is None
    assert ca.auth_mode == "ntlm"

    # LDAPS with trust bundle
    ca_ldaps = CertificateAuthority(
        label="LDAPS CA",
        kind="adcs_rpc",
        url="ca.corp.example",
        username="LAB\\enroll-svc",
        ldap_host="ldaps://dc01.corp.example:636",
        tls_verify="trust_bundle",
        tls_trust_id="mat-ca-1",
    )
    assert ca_ldaps.ldap_host == "dc01.corp.example"
    assert ca_ldaps.ldap_port == 636
    assert ca_ldaps.ldap_transport == "ldaps"
    assert ca_ldaps.tls_verify == "trust_bundle"

    # Basic auth forbidden on adcs_rpc
    with pytest.raises(ValidationError):
        CertificateAuthority(
            label="Bad Auth",
            kind="adcs_rpc",
            url="ca.corp.example",
            auth_mode="basic",
            username="LAB\\enroll-svc",
        )

    # LDAPS with tls_verify='none' forbidden
    with pytest.raises(ValidationError):
        CertificateAuthority(
            label="Bad LDAPS",
            kind="adcs_rpc",
            url="ca.corp.example",
            username="LAB\\enroll-svc",
            ldap_transport="ldaps",
            tls_verify="none",
        )

    # SASL with trust_bundle forbidden
    with pytest.raises(ValidationError):
        CertificateAuthority(
            label="Bad SASL",
            kind="adcs_rpc",
            url="ca.corp.example",
            username="LAB\\enroll-svc",
            ldap_transport="sasl",
            tls_verify="trust_bundle",
            tls_trust_id="mat-ca-1",
        )


def test_ad_domain_derivation_helpers():
    assert derive_ad_domain_from_dn("DC=corp,DC=example") == "corp.example"
    assert derive_ad_domain_from_dn("CN=Users,DC=sub,DC=corp,DC=example") == "sub.corp.example"
    assert derive_ad_domain_from_dn("CN=NoDomain") is None

    assert derive_ad_domain_from_hostname("ca.corp.example") == "corp.example"
    assert derive_ad_domain_from_hostname("dc01.sub.corp.example.") == "sub.corp.example"
    assert derive_ad_domain_from_hostname("192.0.2.50") is None
    assert derive_ad_domain_from_hostname("2001:db8::1") is None
    assert derive_ad_domain_from_hostname("localhost") is None
    assert derive_ad_domain_from_hostname("example.local") is None

    assert derive_ad_domain_from_username("enroll-svc@corp.example") == "corp.example"
    assert derive_ad_domain_from_username("LAB\\enroll-svc") is None

    _, ca_cert = make_ad_ca_cert("corp-DC01-CA", dc_parts=("corp", "example"))
    pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    assert derive_ad_domain_from_cert_pem(pem) == "corp.example"


def test_storage_backward_compatibility_with_legacy_adcs_certsrv_records():
    """Existing v1/v2 SQLite DBs without ca_name/ldap_* keys must load cleanly."""
    cfg = initial_configuration()
    legacy_ca = {
        "id": "ca-legacy-1",
        "label": "Existing Web CA",
        "kind": "adcs_certsrv",
        "url": "https://ca.example.local/certsrv",
        "auth_mode": "ntlm",
        "username": "LAB\\enroll-svc",
        "password": "secret",
        "default_template": "User",
        "tls_verify": "system",
        "tls_trust_id": None,
        "timeout_seconds": 15.0,
    }
    lab, startup = split_configuration(cfg)
    lab["radius"]["certificate_authorities"] = {"ca-legacy-1": legacy_ca}
    loaded = compose_configuration(lab, startup)
    ca = loaded.radius.certificate_authorities["ca-legacy-1"]
    assert ca.kind == "adcs_certsrv"
    assert ca.url == "https://ca.example.local/certsrv"
    assert ca.ca_name is None
    assert ca.ldap_host is None
    assert ca.ldap_port is None
    assert ca.ldap_transport is None


def test_ldap_discovery_sasl_ldaps_legacy_root_and_starttls():
    """Verify real socket LDAPv3 over SASL sign/seal, LDAPS+CBT (incl. VERIFY_X509_STRICT), and StartTLS+CBT."""
    # 1. LDAP 389 SASL GSS-SPNEGO NTLMv2 signing & sealing + multi-CA + V1/V2/V3/V4 templates
    with MockAdcsNativeSuite(
        ldap_mode="sasl",
        extra_cas=[{"name": "corp-SUB02-CA", "dns_hostname": "ca2.corp.example", "templates": ["User"]}],
    ) as suite:
        disc = discover_adcs_via_ldap_sync(
            AdcsLdapConfig(
                host="127.0.0.1",
                port=suite.ldap.port,
                transport="sasl",
                username="LAB\\enroll-svc",
                password=suite.ldap.password,
                tls_verify="none",
            ),
            target_rpc_host="ca.corp.example",
        )
        assert suite.ldap.sasl_binds == 1
        assert suite.ldap.sealed_searches >= 4
        assert disc.ad_domain == "corp.example"
        assert disc.selected_ca_name == "corp-DC01-CA"
        assert [c.name for c in disc.discovered_cas] == ["corp-DC01-CA", "corp-SUB02-CA"]
        assert disc.ca_certificate_summary is not None
        assert disc.ca_certificate_summary["chain_length"] == 2
        by_name = {t.name: t for t in disc.templates}
        assert set(by_name) == {"User", "Machine", "WorkstationEapTls", "ManagedClientV4", "WebServer"}
        # V1 User: signed negative name_flag -> enrollee_supplies_subject=False, client_auth=True
        assert by_name["User"].schema_version == 1
        assert by_name["User"].enrollee_supplies_subject is False
        assert by_name["User"].client_auth is True
        assert by_name["User"].requires_manager_approval is False
        # V2 Machine: enrollee_supplies_subject=False, client_auth=True
        assert by_name["Machine"].schema_version == 2
        assert by_name["Machine"].enrollee_supplies_subject is False
        assert by_name["Machine"].client_auth is True
        # V3 WorkstationEapTls: enrollee_supplies_subject=True, client_auth=True
        assert by_name["WorkstationEapTls"].schema_version == 3
        assert by_name["WorkstationEapTls"].enrollee_supplies_subject is True
        assert by_name["WorkstationEapTls"].client_auth is True
        # V4 ManagedClientV4: enrollee_supplies_subject=True, client_auth=True, approval=True
        assert by_name["ManagedClientV4"].schema_version == 4
        assert by_name["ManagedClientV4"].enrollee_supplies_subject is True
        assert by_name["ManagedClientV4"].client_auth is True
        assert by_name["ManagedClientV4"].requires_manager_approval is True
        # WebServer: client_auth=False
        assert by_name["WebServer"].client_auth is False
        # Client Auth + Custom CN/SAN templates sorted first!
        assert disc.templates[0].client_auth is True
        assert disc.templates[0].enrollee_supplies_subject is True

    # 2. LDAPS with legacy AD CS root CA (non-critical BasicConstraints -> VERIFY_X509_STRICT test) + CBT
    with MockAdcsNativeSuite(ldap_mode="ldaps", legacy_adcs_ca=True, require_cbt=True) as suite:
        disc = discover_adcs_via_ldap_sync(
            AdcsLdapConfig(
                host="127.0.0.1",
                port=suite.ldap.port,
                transport="ldaps",
                username="LAB\\enroll-svc",
                password=suite.ldap.password,
                tls_verify="trust_bundle",
                tls_trust_pem=suite.ca_chain_pem,
            )
        )
        assert suite.ldap.sasl_binds == 1
        assert suite.ldap.tls_searches >= 4
        assert disc.ad_domain == "corp.example"
        assert disc.tls_peer is not None
        assert disc.tls_peer.issued_by_ca is True
        assert disc.tls_peer.matches_host is True

    # 3. LDAP + StartTLS (1.3.6.1.4.1.1466.20037) + CBT
    with MockAdcsNativeSuite(ldap_mode="starttls", require_cbt=True) as suite:
        disc = discover_adcs_via_ldap_sync(
            AdcsLdapConfig(
                host="127.0.0.1",
                port=suite.ldap.port,
                transport="starttls",
                username="LAB\\enroll-svc",
                password=suite.ldap.password,
                tls_verify="trust_bundle",
                tls_trust_pem=suite.ca_chain_pem,
            )
        )
        assert suite.ldap.starttls_upgrades == 1
        assert suite.ldap.tls_searches >= 4
        assert disc.ad_domain == "corp.example"


@pytest.mark.parametrize("header_sign,frag_bytes", [(True, None), (False, None), (True, 512)])
def test_rpc_ms_icpr_roundtrip_header_sign_and_fragmentation(header_sign: bool, frag_bytes: int | None):
    """Verify real SMB2 + DCE/RPC PKT_PRIVACY (with/without header signing + multi-frag reassembly)."""
    with MockAdcsNativeSuite(
        ldap_mode="sasl",
        support_header_sign=header_sign,
        fragment_response_bytes=frag_bytes,
    ) as suite:
        cfg = AdcsRpcConfig(
            host="127.0.0.1",
            port=suite.rpc.port,
            username="LAB\\enroll-svc",
            password=suite.rpc.password,
            ca_name="corp-DC01-CA",
            ldap_host="127.0.0.1",
            ldap_port=suite.ldap.port,
            ldap_transport="sasl",
            tls_verify="none",
        )
        disc = asyncio.run(adcs_rpc_test_connection(cfg))
        assert disc.rpc_reachable is True
        assert disc.resolved_ca_name == "corp-DC01-CA"
        assert disc.ad_domain == "corp.example"
        assert suite.rpc.rpc_binds >= 1

        csr = generate_csr(
            CsrParameters(
                common_name="workstation-01.corp.example",
                dns_names=("workstation-01.corp.example",),
                key_type="ec256",
            )
        )
        key_spki = private_key_spki(csr.private_key_pem)
        outcome = asyncio.run(
            adcs_rpc_submit_csr(
                cfg,
                csr.csr_pem,
                template="WorkstationEapTls",
                expected_public_key_spki=key_spki,
            )
        )
        assert outcome.status == "issued"
        assert outcome.chain_length == 3
        assert outcome.certificate_pem is not None
        certs = x509.load_pem_x509_certificates(outcome.certificate_pem.encode("utf-8"))
        assert len(certs) == 3
        assert public_key_spki(certs[0].public_key()) == key_spki
        assert suite.rpc.last_authority == "corp-DC01-CA"
        assert suite.rpc.last_template == "WorkstationEapTls"
        assert suite.rpc.signed_smb_requests > 0


def test_api_adcs_rpc_end_to_end_lifecycle_and_security(tmp_path):
    """Full API E2E: save CA, Test+Import chain, auto-enroll, pending->approve->fetch, CN override, RBAC, redaction."""
    db_path = tmp_path / "switch.db"
    key = Fernet.generate_key()
    store = Store(str(db_path), key)
    cfg = initial_configuration(2)
    cfg.paused = True
    try:
        with MockAdcsNativeSuite(ldap_mode="sasl") as suite, TestClient(create_app(store, cfg)) as client:
            admin = identity(client, setup=True)
            use(client, admin)
            configure(client)
            viewer = identity(client, "local-viewer", VIEWER)
            use(client, admin)

            # 1. Draft Test & Discover + Import CA trust bundle
            rev = client.get("/api/v1/topology").json()["configuration_revision"]
            r = client.post(
                "/api/v1/radius/cas/test",
                json={
                    "label": "Lab Native AD CS",
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    "password": suite.rpc.password,
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                    "import_trust_bundle": True,
                    "expected_configuration_revision": rev,
                },
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["ok"] is True
            assert body["kind"] == "adcs_rpc"
            assert body["ca_type"] == "enterprise"
            assert body["ad_domain"] == "corp.example"
            assert body["resolved_ca_name"] == "corp-DC01-CA"
            assert body["rpc_reachable"] is True
            assert body["imported_material"]["created"] is True
            assert body["imported_material"]["chain_length"] == 2
            assert any(
                t["name"] == "WorkstationEapTls"
                and t["schema_version"] == 3
                and t["enrollee_supplies_subject"] is True
                and t["client_auth"] is True
                for t in body["templates"]
            )

            # 2. Save Native RPC CA profile (password encrypted at rest, redacted from API reads)
            ca_res = change(
                client,
                "/radius/cas",
                {
                    "label": "Lab Native AD CS",
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    "password": suite.rpc.password,
                    "ca_name": "corp-DC01-CA",
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                    "default_template": "WorkstationEapTls",
                },
            )
            assert ca_res.status_code == 200, ca_res.text
            ca_id = ca_res.json()["id"]
            assert ca_res.json()["ca"]["has_password"] is True
            assert "password" not in ca_res.json()["ca"]

            cas_read = client.get("/api/v1/radius/cas").json()["data"][ca_id]
            assert cas_read["kind"] == "adcs_rpc"
            assert cas_read["has_password"] is True
            assert "password" not in cas_read
            # Verify plaintext password never appears in raw SQLite bytes.
            assert suite.rpc.password.encode("utf-8") not in db_path.read_bytes()

            # 3. 1-click Generate & Enroll -> immediate PKCS#7 chain installation
            enroll_res = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "workstation-01",
                    "common_name": "workstation-01.corp.example",
                    "key_type": "ec256",
                    "dns_names": ["workstation-01.corp.example"],
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                },
            )
            assert enroll_res.status_code == 200, enroll_res.text
            eb = enroll_res.json()
            assert eb["status"] == "ready"
            assert eb["chain_length"] == 3
            assert "CN=workstation-01.corp.example" in eb["subject"]
            assert eb.get("subject_warning") is None

            # 4. Pending approval template (ManagedClientV4) -> Pending -> Approve -> Check/Fetch
            pending_res = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "managed-client-01",
                    "common_name": "managed-01.corp.example",
                    "key_type": "ec256",
                    "dns_names": ["managed-01.corp.example"],
                    "ca_id": ca_id,
                    "template": "ManagedClientV4",
                },
            )
            assert pending_res.status_code == 200, pending_res.text
            pb = pending_res.json()
            assert pb["status"] == "pending_csr"
            assert pb["enrollment_status"] == "pending_approval"
            req_id = pb["enrollment_request_id"]
            mat_id = pb["id"]

            # Poll before approval -> still pending
            still_pending = change(
                client,
                f"/radius/materials/{mat_id}/check-enrollment",
                {},
            )
            assert still_pending.status_code == 200
            assert still_pending.json()["enrollment_status"] == "pending_approval"

            # Approve on CA -> poll again -> installed!
            suite.rpc.approve(req_id)
            fetched = change(
                client,
                f"/radius/materials/{mat_id}/check-enrollment",
                {},
            )
            assert fetched.status_code == 200, fetched.text
            assert fetched.json()["status"] == "ready"
            assert fetched.json()["chain_length"] == 3

            # 5. Template with enrollee_supplies_subject=False ("User") -> AD CS overrides CN -> subject_warning returned!
            override_res = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "override-client",
                    "common_name": "alice.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "User",
                },
            )
            assert override_res.status_code == 200, override_res.text
            ob = override_res.json()
            assert ob["status"] == "ready"
            assert "CN=enroll-svc" in ob["subject"]
            assert ob.get("subject_warning")
            assert "alice.corp.example" in ob["subject_warning"]

            # 6. Viewer RBAC: read allowed, test/save/enroll denied (403)
            use(client, viewer)
            assert client.get("/api/v1/radius/cas").status_code == 200
            assert client.post("/api/v1/radius/cas/test", json={"ca_id": ca_id}).status_code == 403
    finally:
        store.close()


def test_api_adcs_rpc_errors_wrong_key_denied_missing_pipe_and_prompt_password(store):
    """Verify SPKI mismatch rejection, denied HRESULT, missing \\pipe\\cert, and prompt-on-enroll mode."""
    cfg = initial_configuration(2)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)

        # Missing \pipe\cert
        with MockAdcsNativeSuite(ldap_mode="sasl", pipe_missing=True) as suite:
            r = client.post(
                "/api/v1/radius/cas/test",
                json={
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    "password": suite.rpc.password,
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                },
            )
            assert r.status_code == 502
            assert "\\pipe\\cert" in r.json()["detail"]

        # Wrong key returned by CA -> rejected, pending CSR preserved
        with MockAdcsNativeSuite(ldap_mode="sasl", return_wrong_key=True) as suite:
            ca_id = change(
                client,
                "/radius/cas",
                {
                    "label": "Mismatch CA",
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    # Prompt-on-enroll: omit password!
                    "ca_name": "corp-DC01-CA",
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                },
            ).json()["id"]

            # Missing one-shot password -> 422
            no_pw = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "needs-pw",
                    "common_name": "host1.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                },
            )
            assert no_pw.status_code == 422

            # With one-shot password -> wrong key returned -> 502 key mismatch
            bad_key = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "mismatch-client",
                    "common_name": "host1.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                    "password": suite.rpc.password,
                },
            )
            assert bad_key.status_code == 502
            assert "match" in bad_key.json()["detail"].lower()

        # Denied HRESULT -> clear 502 error
        with MockAdcsNativeSuite(ldap_mode="sasl", default_disposition="deny", deny_hresult=0x80094012) as suite:
            ca_id = change(
                client,
                "/radius/cas",
                {
                    "label": "Deny CA",
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    "password": suite.rpc.password,
                    "ca_name": "corp-DC01-CA",
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                },
            ).json()["id"]
            denied = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "denied-client",
                    "common_name": "denied.corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                },
            )
            assert denied.status_code == 502
            assert "0x80094012" in denied.json()["detail"]


def test_certsrv_discovery_returns_ad_domain(store):
    """Verify adcs_certsrv /api/v1/radius/cas/test also returns ad_domain derived from CA cert DC= or fallback."""
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockCertSrvServer(use_tls=False, auth_mode="ntlm", enterprise=True) as mock_ca, TestClient(create_app(store, cfg)) as client:
        # Replace mock CA cert with one carrying DC=corp,DC=example Subject RDNs.
        root_k, root_c = make_ad_ca_cert("Lab Root CA", dc_parts=("corp", "example"))
        iss_k, iss_c = make_ad_ca_cert("corp-CA01", dc_parts=("corp", "example"), issuer_key=root_k, issuer_cert=root_c)
        mock_ca.root_key, mock_ca.root_cert = root_k, root_c
        mock_ca.issuing_key, mock_ca.issuing_cert = iss_k, iss_c

        sign_in(client, store)
        r = client.post(
            "/api/v1/radius/cas/test",
            json={
                "kind": "adcs_certsrv",
                "url": mock_ca.base_url,
                "auth_mode": "ntlm",
                "username": f"{mock_ca.domain}\\{mock_ca.username}",
                "password": mock_ca.password,
                "tls_verify": "none",
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["ad_domain"] == "corp.example"


def test_api_adcs_rpc_enroll_existing_csr_with_auto_discovered_ca_name_and_bad_password(store):
    """Verify existing pending CSR enrollment auto-discovers CA name via AD LDAP and surfaces bad credentials cleanly."""
    cfg = initial_configuration(2)
    cfg.paused = True
    with MockAdcsNativeSuite(ldap_mode="sasl") as suite, TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)

        # Save CA WITHOUT ca_name -> must auto-resolve corp-DC01-CA via AD LDAP on enroll!
        ca_id = change(
            client,
            "/radius/cas",
            {
                "label": "Auto-CA Native",
                "kind": "adcs_rpc",
                "url": f"127.0.0.1:{suite.rpc.port}",
                "username": "LAB\\enroll-svc",
                "password": suite.rpc.password,
                "ldap_host": "127.0.0.1",
                "ldap_port": suite.ldap.port,
                "ldap_transport": "sasl",
            },
        ).json()["id"]

        # Create manual pending CSR first
        csr_res = change(
            client,
            "/radius/materials/csr",
            {
                "label": "manual-ws-02",
                "common_name": "ws-02.corp.example",
                "key_type": "ec256",
                "dns_names": ["ws-02.corp.example"],
            },
        )
        assert csr_res.status_code == 200, csr_res.text
        mat_id = csr_res.json()["id"]

        # Bad override password -> 502 auth error, CSR remains pending
        bad = change(
            client,
            f"/radius/materials/{mat_id}/enroll",
            {"ca_id": ca_id, "template": "WorkstationEapTls", "password": "WrongPassword!00"},
        )
        assert bad.status_code == 502
        assert "auth" in bad.json()["detail"].lower() or "credentials" in bad.json()["detail"].lower()

        # Enroll existing CSR with saved password -> auto-discovers corp-DC01-CA and installs 3-cert chain!
        ok = change(
            client,
            f"/radius/materials/{mat_id}/enroll",
            {"ca_id": ca_id, "template": "WorkstationEapTls"},
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == "ready"
        assert ok.json()["chain_length"] == 3
        assert suite.rpc.last_authority == "corp-DC01-CA"
        assert suite.rpc.signed_smb_requests > 0


def test_smb_unc_host_formatting():
    """Windows UNC paths must encode IPv6 literals via *.ipv6-literal.net while preserving hostnames/IPv4."""
    assert _smb_unc_host("ca.example.local") == "ca.example.local"
    assert _smb_unc_host("192.0.2.50") == "192.0.2.50"
    assert _smb_unc_host("2001:db8::50") == "2001-db8--50.ipv6-literal.net"
    assert _smb_unc_host("[2001:db8::50]") == "2001-db8--50.ipv6-literal.net"
    assert _smb_unc_host("::1") == "--1.ipv6-literal.net"
    assert _smb_unc_host("[2001:0db8:0000:0000:0000:0000:0000:0050]") == "2001-db8--50.ipv6-literal.net"
    assert _smb_unc_host("fe80::1%eth0") == "fe80--1seth0.ipv6-literal.net"
    assert _smb_unc_host("[fe80::1%12]") == "fe80--1s12.ipv6-literal.net"


def test_api_adcs_rpc_refused_smb_port_returns_502(store):
    """Refused SMB port (smbprotocol ValueError) must return HTTP 502, never unhandled HTTP 500."""
    # Allocate and close a loopback port so connect() gets ECONNREFUSED immediately.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    cfg = initial_configuration(2)
    cfg.paused = True
    with MockAdcsNativeSuite(ldap_mode="sasl") as suite, TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        r = change(
            client,
            "/radius/cas/test",
            {
                "kind": "adcs_rpc",
                "url": f"127.0.0.1:{closed_port}",
                "username": "LAB\\enroll-svc",
                "password": suite.rpc.password,
                "ldap_host": "127.0.0.1",
                "ldap_port": suite.ldap.port,
                "ldap_transport": "sasl",
                "timeout_seconds": 3,
            },
        )
        assert r.status_code == 502, r.text
        detail = r.json()["detail"]
        assert "SMB/RPC" in detail
        assert str(closed_port) in detail


def test_smb_hanging_negotiate_timeout_does_not_leak_msg_worker_thread():
    """Hanging SMB2_NEGOTIATE timeout must disconnect transport and reap msg_worker thread cleanly."""
    accepted: list[socket.socket] = []
    stop_evt = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    hang_port = srv.getsockname()[1]

    def _accept_and_hang():
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                accepted.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept_and_hang, daemon=True)
    t.start()
    try:
        cfg = AdcsRpcConfig(
            host="127.0.0.1",
            port=hang_port,
            username="LAB\\enroll-svc",
            password="SyntheticLabPass!99",
            timeout_seconds=1.5,
        )
        pipe = _SmbNamedPipeTransport(cfg)
        with pytest.raises(AdcsRpcError) as exc_info:
            pipe.connect()
        assert exc_info.value.code == "timeout"

        # Give the OS a brief moment if needed and assert zero leaked msg_worker threads for hang_port.
        worker_name = f"msg_worker-127.0.0.1:{hang_port}"
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not any(th.name == worker_name and th.is_alive() for th in threading.enumerate()):
                break
            time.sleep(0.05)
        leaked = [th.name for th in threading.enumerate() if th.name == worker_name and th.is_alive()]
        assert leaked == [], f"Leaked smbprotocol worker thread(s): {leaked}"
    finally:
        stop_evt.set()
        srv.close()
        for c in accepted:
            try:
                c.close()
            except OSError:
                pass
        t.join(timeout=2)


def test_ad_sid_decoding_subject_dn_lookup_and_ldap_hardening():
    """Verify binary objectSid decoding, unambiguous AD user/computer lookup, special-char safety,
    msPKI-Certificate-Application-Policy EKU, ;binary attribute options, paged templates, and multi-CA IP preference."""
    from switchlab.adcs_ldap import (
        decode_windows_sid,
        escape_ldap_filter_value,
        format_kb5014754_sid_uri,
        lookup_ad_subject_dn_sync,
    )
    from mock_adcs_rpc import encode_windows_sid

    sid_str = "S-1-5-21-3623811015-3361044348-30300820-1104"
    assert decode_windows_sid(encode_windows_sid(sid_str)) == sid_str
    assert decode_windows_sid(b"\x01\x01") is None  # too short
    assert decode_windows_sid(b"\x02\x00\x00\x00\x00\x00\x00\x05") is None  # bad revision
    assert decode_windows_sid(b"\x01\x02\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00") is None  # truncated sub-auth
    assert format_kb5014754_sid_uri(sid_str) == f"tag:microsoft.com,2022-09-14:sid:{sid_str}"
    assert escape_ldap_filter_value("a*b(c)d\\e\x00") == "a\\2ab\\28c\\29d\\5ce\\00"

    directory = [
        {
            "dn": "CN=testuser,CN=Users,DC=corp,DC=example",
            "cn": "testuser",
            "sAMAccountName": "testuser",
            "userPrincipalName": "testuser@corp.example",
            "mail": "testuser@corp.example",
            "objectSid": sid_str,
            "objectClass": ["top", "person", "organizationalPerson", "user"],
        },
        {
            "dn": "CN=Alice Ops,OU=Engineering,DC=corp,DC=example",
            "cn": "Alice Ops",
            "sAMAccountName": "aops",
            "userPrincipalName": "aops@corp.example",
            "objectSid": "S-1-5-21-3623811015-3361044348-30300820-1201",
            "objectClass": ["top", "person", "organizationalPerson", "user"],
        },
        # Ambiguous CN pair in two different OUs (no matching sAMAccountName/UPN when queried by CN only)
        {
            "dn": "CN=Shared Name,OU=SiteA,DC=corp,DC=example",
            "cn": "Shared Name",
            "sAMAccountName": "shared-a",
            "objectClass": ["top", "person", "organizationalPerson", "user"],
        },
        {
            "dn": "CN=Shared Name,OU=SiteB,DC=corp,DC=example",
            "cn": "Shared Name",
            "sAMAccountName": "shared-b",
            "objectClass": ["top", "person", "organizationalPerson", "user"],
        },
        {
            "dn": "CN=WORKSTATION-02,OU=Workstations,DC=corp,DC=example",
            "cn": "WORKSTATION-02",
            "sAMAccountName": "WORKSTATION-02$",
            "dNSHostName": "WORKSTATION-02.corp.example",
            "objectSid": "S-1-5-21-3623811015-3361044348-30300820-2002",
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
        },
    ]

    custom_templates = [
        {
            "cn": "CustomV4AppPolicy",
            "displayName": "Custom V4 EAP-TLS",
            "schema_version": 4,
            "name_flag": 1,
            "enroll_flag": 0,
            # EKU set only via msPKI-Certificate-Application-Policy (no pKIExtendedKeyUsage)
            "app_policies": ["1.3.6.1.5.5.7.3.2"],
        },
        {
            "cn": "User",
            "displayName": "User",
            "schema_version": 1,
            "name_flag": -2113929216,
            "enroll_flag": 0,
            "ekus": ["1.3.6.1.5.5.7.3.2"],
        },
        {
            "cn": "Machine",
            "displayName": "Computer",
            "schema_version": 2,
            "name_flag": 0x10000000,
            "enroll_flag": 0,
            "ekus": ["1.3.6.1.5.5.7.3.2"],
        },
    ]

    with MockAdcsNativeSuite(
        ldap_mode="sasl",
        templates=custom_templates,
        directory_objects=directory,
        template_page_size=1,  # Force 3 paged LDAP responses!
        binary_attr_options=True,  # Test ";binary" & ";range=0-1499" option stripping
        extra_cas=[{"name": "stale-empty-ca", "dns_hostname": "old.corp.example", "templates": [], "has_ca_certificate": False}],
    ) as suite:
        ldap_cfg = AdcsLdapConfig(
            host="127.0.0.1",
            port=suite.ldap.port,
            transport="sasl",
            username="LAB\\enroll-svc",
            password=suite.ldap.password,
            tls_verify="none",
        )

        # 1. Discovery with paged results, ;binary/;range options, msPKI-Certificate-Application-Policy, and IP target
        disc = discover_adcs_via_ldap_sync(ldap_cfg, target_rpc_host="127.0.0.1")
        assert disc.selected_ca_name == "corp-DC01-CA"
        by_name = {t.name: t for t in disc.templates}
        assert set(by_name) == {"CustomV4AppPolicy", "User", "Machine"}
        assert by_name["CustomV4AppPolicy"].client_auth is True
        assert by_name["CustomV4AppPolicy"].enrollee_supplies_subject is True
        assert by_name["CustomV4AppPolicy"].display_name == "Custom V4 EAP-TLS"

        # 2. User lookup by UPN, DOMAIN\user, and OU-placed sAMAccountName
        res_user = lookup_ad_subject_dn_sync(ldap_cfg, common_name="testuser", upn="testuser@corp.example")
        assert res_user is not None
        assert res_user.object_kind == "user"
        assert res_user.distinguished_name == "CN=testuser,CN=Users,DC=corp,DC=example"
        assert res_user.object_sid == sid_str

        res_ou_user = lookup_ad_subject_dn_sync(ldap_cfg, common_name="LAB\\aops")
        assert res_ou_user is not None
        assert res_ou_user.distinguished_name == "CN=Alice Ops,OU=Engineering,DC=corp,DC=example"
        assert res_ou_user.object_sid == "S-1-5-21-3623811015-3361044348-30300820-1201"

        # 3. Computer lookup by dNSHostName and short host$
        res_comp = lookup_ad_subject_dn_sync(
            ldap_cfg,
            common_name="workstation-02.corp.example",
            dns_names=("workstation-02.corp.example",),
        )
        assert res_comp is not None
        assert res_comp.object_kind == "computer"
        assert res_comp.distinguished_name == "CN=WORKSTATION-02,OU=Workstations,DC=corp,DC=example"
        assert res_comp.object_sid == "S-1-5-21-3623811015-3361044348-30300820-2002"

        # 4. Ambiguous CN returns None (never picks a random wrong user)
        assert lookup_ad_subject_dn_sync(ldap_cfg, common_name="Shared Name") is None

        # 5. Not found and wildcard injection characters safely return None
        assert lookup_ad_subject_dn_sync(ldap_cfg, common_name="nonexistent-lab-user") is None
        assert lookup_ad_subject_dn_sync(ldap_cfg, common_name="*)(objectClass=*") is None


def test_api_enroll_auto_ad_dn_sid_and_one_shot_account_override(tmp_path):
    """Verify Pattern 2 (auto AD DN + KB5014754 SID URI SAN) and Pattern 1 (one-shot AD account override
    with strict password requirement and zero saved CA mutation)."""
    db_path = tmp_path / "switch.db"
    key = Fernet.generate_key()
    store = Store(str(db_path), key)
    cfg = initial_configuration(2)
    cfg.paused = True
    user_sid = "S-1-5-21-3623811015-3361044348-30300820-1104"
    override_pass = "UserOneShotPass!42"
    directory = [
        {
            "dn": "CN=testuser,CN=Users,DC=corp,DC=example",
            "cn": "testuser",
            "sAMAccountName": "testuser",
            "userPrincipalName": "testuser@corp.example",
            "objectSid": user_sid,
            "objectClass": ["top", "person", "organizationalPerson", "user"],
        },
        {
            "dn": "CN=WORKSTATION-02,OU=Workstations,DC=corp,DC=example",
            "cn": "WORKSTATION-02",
            "sAMAccountName": "WORKSTATION-02$",
            "dNSHostName": "workstation-02.corp.example",
            "objectSid": "S-1-5-21-3623811015-3361044348-30300820-2002",
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
        },
    ]
    try:
        with MockAdcsNativeSuite(
            ldap_mode="sasl",
            directory_objects=directory,
            extra_accounts=[("testuser", override_pass)],
        ) as suite, TestClient(create_app(store, cfg)) as client:
            admin = identity(client, setup=True)
            use(client, admin)

            ca_res = change(
                client,
                "/radius/cas",
                {
                    "label": "Lab Native AD CS",
                    "kind": "adcs_rpc",
                    "url": f"127.0.0.1:{suite.rpc.port}",
                    "username": "LAB\\enroll-svc",
                    "password": suite.rpc.password,
                    "ca_name": "corp-DC01-CA",
                    "ldap_host": "127.0.0.1",
                    "ldap_port": suite.ldap.port,
                    "ldap_transport": "sasl",
                    "default_template": "WorkstationEapTls",
                },
            )
            assert ca_res.status_code == 200, ca_res.text
            ca_id = ca_res.json()["id"]

            # Pattern 2A: User enrollment auto-resolves full AD DN + KB5014754 SID URI SAN, zero subject_warning.
            enr_user = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "testuser auto-dn",
                    "common_name": "testuser",
                    "upn": "testuser@corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                },
            )
            assert enr_user.status_code == 200, enr_user.text
            ubody = enr_user.json()
            assert ubody["status"] == "ready"
            assert ubody["subject"] == "CN=testuser,CN=Users,DC=corp,DC=example"
            assert ubody["subject_warning"] is None
            assert suite.rpc.last_csr_der is not None
            submitted_csr = x509.load_der_x509_csr(suite.rpc.last_csr_der)
            assert submitted_csr.subject.rfc4514_string() == "CN=testuser,CN=Users,DC=corp,DC=example"
            san = submitted_csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert f"tag:microsoft.com,2022-09-14:sid:{user_sid}" in san.get_values_for_type(x509.UniformResourceIdentifier)

            # Pattern 2B: Synthetic identity not in AD gracefully falls back to CN=... without failing.
            enr_synth = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "synthetic-device",
                    "common_name": "synthetic-only.corp.example",
                    "dns_names": ["synthetic-only.corp.example"],
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "WorkstationEapTls",
                },
            )
            assert enr_synth.status_code == 200, enr_synth.text
            assert enr_synth.json()["subject"] == "CN=synthetic-only.corp.example"

            # Pattern 1 Security invariant: username override WITHOUT password MUST be rejected (HTTP 422)!
            bad_override = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "bad-override",
                    "common_name": "testuser",
                    "upn": "testuser@corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "User",
                    "username": "testuser@corp.example",
                },
            )
            assert bad_override.status_code == 422
            assert "Password is required when enrolling as a different AD account" in bad_override.text

            # Pattern 1: One-shot username + password override authenticates as testuser and never mutates saved CA!
            suite.rpc.override_subject_cn = "Test User Display"
            enr_override = change(
                client,
                "/radius/materials/enroll",
                {
                    "label": "testuser one-shot",
                    "common_name": "testuser",
                    "upn": "testuser@corp.example",
                    "key_type": "ec256",
                    "ca_id": ca_id,
                    "template": "User",
                    "username": "LAB\\testuser",
                    "password": override_pass,
                },
            )
            assert enr_override.status_code == 200, enr_override.text
            obody = enr_override.json()
            assert obody["status"] == "ready"
            assert obody["subject_warning"] is None
            assert suite.rpc.last_rpc_principal is not None
            assert "testuser" in suite.rpc.last_rpc_principal.lower()

            # Saved CA profile & events must never contain the one-shot credentials!
            ca_after = client.get("/api/v1/radius/cas").json()["data"][ca_id]
            assert ca_after["username"] == "LAB\\enroll-svc"
            events_blob = json.dumps(client.get("/api/v1/events").json())
            assert override_pass not in events_blob
            assert "LAB\\testuser" not in events_blob
    finally:
        store.close()
