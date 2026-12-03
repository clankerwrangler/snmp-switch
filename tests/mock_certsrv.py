"""Local mock Windows AD CS Web Enrollment (/certsrv) server for tests.

Uses real HTTP/1.1 keep-alive sockets, real cryptography X.509/PKCS#7 chains,
and real pyspnego NTLMv2 (+ optional RFC 5929 tls-server-end-point CBT over HTTPS).
Strictly neutral synthetic test data only.
"""
from __future__ import annotations

import base64
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import spnego
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import SpnegoError


def make_ca_cert(common_name: str, *, issuer_key=None, issuer_cert=None, critical_basic_constraints: bool = True):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=critical_basic_constraints)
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
            critical=critical_basic_constraints,
        )
        .sign(issuer_key or key, hashes.SHA256())
    )
    return key, cert


def make_server_cert(
    ca_key,
    ca_cert,
    *,
    dns_name: str = "localhost",
    ip_str: str | None = "127.0.0.1",
    self_signed: bool = False,
):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    sans: list[x509.GeneralName] = [x509.DNSName(dns_name)]
    if ip_str is not None:
        sans.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if self_signed else ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key if self_signed else ca_key, hashes.SHA256())
    )
    return key, cert


def sign_csr_with_ca(
    csr_pem: str,
    ca_key,
    ca_cert,
    *,
    override_subject_cn: str | None = None,
) -> x509.Certificate:
    csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    assert csr.is_signature_valid
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = (
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, override_subject_cn)])
        if override_subject_cn
        else csr.subject
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=365))
    )
    if not override_subject_cn:
        for ext in csr.extensions:
            builder = builder.add_extension(ext.value, critical=ext.critical)
    return builder.sign(ca_key, hashes.SHA256())


def _cbt_for_cert(cert: x509.Certificate) -> GssChannelBindings:
    der = cert.public_bytes(serialization.Encoding.DER)
    sig_alg = cert.signature_hash_algorithm
    digest_alg = hashes.SHA256() if (sig_alg is None or sig_alg.name.lower() in ("md5", "sha1")) else sig_alg
    h = hashes.Hash(digest_alg)
    h.update(der)
    return GssChannelBindings(application_data=b"tls-server-end-point:" + h.finalize())


class MockCertSrvServer:
    """Real socket HTTP/HTTPS mock of Windows Server AD CS Web Enrollment (/certsrv)."""

    def __init__(
        self,
        *,
        use_tls: bool = False,
        auth_mode: str = "ntlm",
        domain: str = "LAB",
        username: str = "enroll-svc",
        password: str = "SyntheticLabPass!99",
        enterprise: bool = True,
        templates: list[tuple[str, str]] | None = None,
        locale: str = "en",
        default_disposition: str = "issue",
        deny_hresult: str = "0x80094800",
        require_cbt: bool = True,
        renewal_index: int = 0,
        p7b_available: bool = True,
        shuffle_p7b: bool = True,
        return_wrong_key: bool = False,
        enable_control_api: bool = False,
        legacy_adcs_ca: bool = False,
        self_signed_tls: bool = False,
        tls_dns_name: str = "localhost",
        tls_ip: str | None = "127.0.0.1",
        override_subject_cn: str | None = None,
    ):
        self.use_tls = use_tls
        self.auth_mode = auth_mode
        self.domain = domain
        self.username = username
        self.password = password
        self.enterprise = enterprise
        self.templates = templates if templates is not None else [
            ("User", "User"),
            ("Machine", "Computer"),
            ("WorkstationAuth", "Workstation Authentication"),
        ]
        self.locale = locale
        self.default_disposition = default_disposition
        self.deny_hresult = deny_hresult
        self.require_cbt = require_cbt
        self.renewal_index = renewal_index
        self.p7b_available = p7b_available
        self.shuffle_p7b = shuffle_p7b
        self.return_wrong_key = return_wrong_key
        self.enable_control_api = enable_control_api
        self.self_signed_tls = self_signed_tls
        self.override_subject_cn = override_subject_cn

        critical_bc = not legacy_adcs_ca
        self.root_key, self.root_cert = make_ca_cert("Lab Root CA", critical_basic_constraints=critical_bc)
        self.issuing_key, self.issuing_cert = make_ca_cert(
            "Lab Issuing CA",
            issuer_key=self.root_key,
            issuer_cert=self.root_cert,
            critical_basic_constraints=critical_bc,
        )
        self.tls_key, self.tls_cert = make_server_cert(
            self.issuing_key,
            self.issuing_cert,
            dns_name=tls_dns_name,
            ip_str=tls_ip,
            self_signed=self_signed_tls,
        )
        self.server_cbt = _cbt_for_cert(self.tls_cert) if use_tls else None

        self._lock = threading.Lock()
        self.next_req_id = 40
        self.requests: dict[str, dict] = {}
        self.request_log: list[dict] = []
        self.ntlm_handshakes = 0
        self.basic_auth_hits = 0

        self._tmpdir = tempfile.TemporaryDirectory(prefix="mock-certsrv-")
        self._ntlm_user_file = Path(self._tmpdir.name) / "ntlm_users"
        lines = [
            f"{self.domain}:{self.username}:{self.password}",
            f":{self.username}@{self.domain.lower()}.example.local:{self.password}",
            f":{self.username}:{self.password}",
        ]
        self._ntlm_user_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._prev_ntlm_env: str | None = None

        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def ca_chain_pem(self) -> str:
        return (
            self.issuing_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            + self.root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        )

    @property
    def base_url(self) -> str:
        scheme = "https" if self.use_tls else "http"
        return f"{scheme}://127.0.0.1:{self.port}/certsrv"

    @property
    def control_url(self) -> str:
        scheme = "https" if self.use_tls else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    def approve(self, req_id: str) -> None:
        with self._lock:
            entry = self.requests[str(req_id)]
            entry["status"] = "issued"
            if entry["cert"] is None:
                entry["cert"] = sign_csr_with_ca(
                    entry["csr"],
                    self.issuing_key,
                    self.issuing_cert,
                    override_subject_cn=self.override_subject_cn,
                )

    def deny(self, req_id: str, hresult: str = "0x80094011") -> None:
        with self._lock:
            entry = self.requests[str(req_id)]
            entry["status"] = "denied"
            entry["hresult"] = hresult

    def start(self) -> "MockCertSrvServer":
        self._prev_ntlm_env = os.environ.get("NTLM_USER_FILE")
        os.environ["NTLM_USER_FILE"] = str(self._ntlm_user_file)

        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def setup(self):
                super().setup()
                self._ntlm_ctx = None
                self._authenticated = False

            def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", extra_headers=None):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                if extra_headers:
                    for k, v in extra_headers:
                        self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _check_auth(self) -> bool:
                if owner.auth_mode == "none":
                    return True
                if owner.auth_mode == "basic":
                    hdr = self.headers.get("Authorization", "")
                    if hdr.startswith("Basic "):
                        try:
                            raw = base64.b64decode(hdr[6:].strip()).decode("utf-8")
                            user, pwd = raw.split(":", 1)
                            accepted_users = {
                                f"{owner.domain}\\{owner.username}".lower(),
                                f"{owner.username}@{owner.domain.lower()}.example.local".lower(),
                                owner.username.lower(),
                            }
                            if user.lower() in accepted_users and pwd == owner.password:
                                with owner._lock:
                                    owner.basic_auth_hits += 1
                                return True
                        except Exception:
                            pass
                    self._send(
                        401,
                        b"Unauthorized",
                        extra_headers=[("WWW-Authenticate", 'Basic realm="certsrv"')],
                    )
                    return False

                # NTLM mode (connection-oriented over HTTP/1.1 keep-alive).
                if self._authenticated:
                    return True

                hdr = self.headers.get("Authorization", "")
                if not hdr.startswith("NTLM "):
                    self._ntlm_ctx = None
                    self._send(
                        401,
                        b"Unauthorized",
                        extra_headers=[
                            ("WWW-Authenticate", "Negotiate"),
                            ("WWW-Authenticate", "NTLM"),
                        ],
                    )
                    return False

                try:
                    token = base64.b64decode(hdr[5:].strip(), validate=True)
                except Exception:
                    self._send(401, b"Invalid NTLM token", extra_headers=[("WWW-Authenticate", "NTLM")])
                    return False

                if self._ntlm_ctx is None:
                    cbt = owner.server_cbt if (owner.use_tls and owner.require_cbt) else None
                    self._ntlm_ctx = spnego.server(
                        hostname="127.0.0.1",
                        service="HTTP",
                        protocol="ntlm",
                        channel_bindings=cbt,
                    )
                    try:
                        challenge = self._ntlm_ctx.step(token)
                    except SpnegoError:
                        self._ntlm_ctx = None
                        self._send(401, b"NTLM negotiate failed", extra_headers=[("WWW-Authenticate", "NTLM")])
                        return False
                    b64_ch = base64.b64encode(challenge).decode("ascii")
                    self._send(
                        401,
                        b"Challenge",
                        extra_headers=[("WWW-Authenticate", f"NTLM {b64_ch}")],
                    )
                    return False

                try:
                    self._ntlm_ctx.step(token)
                except SpnegoError:
                    self._ntlm_ctx = None
                    self._send(401, b"NTLM authenticate failed", extra_headers=[("WWW-Authenticate", "NTLM")])
                    return False

                if self._ntlm_ctx.complete:
                    self._authenticated = True
                    with owner._lock:
                        owner.ntlm_handshakes += 1
                    return True

                self._ntlm_ctx = None
                self._send(401, b"NTLM incomplete", extra_headers=[("WWW-Authenticate", "NTLM")])
                return False

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _render_issued_html(self, req_id: str) -> bytes:
                if owner.locale == "de":
                    html = (
                        f"<html><head><title>Zertifikat ausgestellt</title></head><body>"
                        f"<script>var nDisposition = 3; var nReqId = {req_id};</script>"
                        f"<p>Das angeforderte Zertifikat wurde ausgestellt.</p>"
                        f'<a href="certnew.cer?ReqID={req_id}&amp;Enc=b64">Zertifikat herunterladen</a>'
                        f'<a href="certnew.p7b?ReqID={req_id}&amp;Enc=b64">Zertifikatkette herunterladen</a>'
                        f"</body></html>"
                    )
                else:
                    html = (
                        f"<html><head><title>Certificate Issued</title></head><body>"
                        f"<script>var nDisposition = 3; var nReqId = {req_id};</script>"
                        f"<p>The certificate you requested was issued to you.</p>"
                        f'<a href="certnew.cer?ReqID={req_id}&amp;Enc=b64">Download certificate</a>'
                        f'<a href="certnew.p7b?ReqID={req_id}&amp;Enc=b64">Download certificate chain</a>'
                        f"</body></html>"
                    )
                return html.encode("utf-8")

            def _render_pending_html(self, req_id: str) -> bytes:
                if owner.locale == "de":
                    html = (
                        f"<html><head><title>Zertifikat steht aus</title></head><body>"
                        f"<script>var nDisposition = 5; AddRequest({req_id}, 'Pending');</script>"
                        f'<p id="locPending">Ihre Zertifikatanforderung wurde empfangen. '
                        f"Sie müssen warten, bis ein Administrator das angeforderte Zertifikat ausstellt.</p>"
                        f'<p id="locInfoReqID">Ihre Anforderungs-ID lautet {req_id}.</p>'
                        f'<a href="certckpn.asp">Status einer ausstehenden Zertifikatanforderung anzeigen</a>'
                        f"</body></html>"
                    )
                else:
                    html = (
                        f"<html><head><title>Certificate Pending</title></head><body>"
                        f"<script>var nDisposition = 5; AddRequest({req_id}, 'Pending');</script>"
                        f'<p id="locPending">Your certificate request has been received. However, you must wait for an administrator to issue the certificate you requested.</p>'
                        f'<p id="locInfoReqID">Your Request Id is {req_id}.</p>'
                        f'<a href="certckpn.asp">View the status of a pending certificate request</a>'
                        f"</body></html>"
                    )
                return html.encode("utf-8")

            def _render_denied_html(self, req_id: str | None, hresult: str) -> bytes:
                req_bit = f"var nReqId = {req_id};" if req_id else ""
                if owner.locale == "de":
                    html = (
                        f"<html><head><title>Zertifikatanforderung verweigert</title></head><body>"
                        f"<script>var nDisposition = 2; {req_bit}</script>"
                        f'<p id="locDenied">Die Zertifikatanforderung wurde verweigert. '
                        f"Fehlercode: {hresult}</p></body></html>"
                    )
                else:
                    html = (
                        f"<html><head><title>Certificate Request Denied</title></head><body>"
                        f"<script>var nDisposition = 2; {req_bit}</script>"
                        f'<p id="locDenied">Your certificate request was denied. '
                        f"Error: {hresult}</p></body></html>"
                    )
                return html.encode("utf-8")

            def _handle_control(self, method: str, path: str, body: bytes) -> bool:
                if not owner.enable_control_api or not path.startswith("/_mock/"):
                    return False
                if method == "POST" and path == "/_mock/config":
                    cfg = json.loads(body.decode("utf-8"))
                    with owner._lock:
                        if "default_disposition" in cfg:
                            owner.default_disposition = cfg["default_disposition"]
                        if "locale" in cfg:
                            owner.locale = cfg["locale"]
                        if "deny_hresult" in cfg:
                            owner.deny_hresult = cfg["deny_hresult"]
                    self._send(200, json.dumps({"ok": True}).encode(), "application/json")
                    return True
                if method == "POST" and path.startswith("/_mock/approve/"):
                    req_id = path.rsplit("/", 1)[-1]
                    owner.approve(req_id)
                    self._send(200, json.dumps({"ok": True, "approved": req_id}).encode(), "application/json")
                    return True
                if method == "POST" and path.startswith("/_mock/deny/"):
                    req_id = path.rsplit("/", 1)[-1]
                    owner.deny(req_id)
                    self._send(200, json.dumps({"ok": True, "denied": req_id}).encode(), "application/json")
                    return True
                return False

            def do_GET(self):
                parsed = urlsplit(self.path)
                if self._handle_control("GET", parsed.path, b""):
                    return
                if not self._check_auth():
                    return
                with owner._lock:
                    owner.request_log.append({"method": "GET", "path": self.path})
                path = parsed.path
                query = parse_qs(parsed.query)

                if path == "/certsrv/certrqxt.asp":
                    if owner.enterprise:
                        options = "\n".join(
                            f'<option value="E;{name};1;0;0">{display}</option>'
                            for name, display in owner.templates
                        )
                        tpl_block = f'<select name="lbCertTemplateID" id="lbCertTemplateID">{options}</select>'
                    else:
                        tpl_block = ""
                    html = (
                        '<html><body><form name="UIForm" action="certfnsh.asp" method="post">'
                        '<textarea name="CertRequest"></textarea>'
                        f"{tpl_block}</form></body></html>"
                    )
                    self._send(200, html.encode("utf-8"))
                    return

                if path == "/certsrv/certcarc.asp":
                    opts = "".join(f'<option value="{i}">CA Renewal {i}</option>' for i in range(owner.renewal_index + 1))
                    html = (
                        f'<html><body><select name="lbCaCert">{opts}</select>'
                        f'<a href="certnew.p7b?ReqID=CACert&amp;Renewal={owner.renewal_index}&amp;Enc=b64">CA Chain</a>'
                        f"</body></html>"
                    )
                    self._send(200, html.encode("utf-8"))
                    return

                if path == "/certsrv/default.asp":
                    html = '<html><body><a href="certrqxt.asp">Request</a><a href="certcarc.asp">CA Cert</a></body></html>'
                    self._send(200, html.encode("utf-8"))
                    return

                if path in ("/certsrv/certnew.p7b", "/certsrv/certnew.cer"):
                    req_id = (query.get("ReqID") or [""])[0]
                    if req_id.lower() == "cacert":
                        renewal = int((query.get("Renewal") or ["0"])[0] or "0")
                        if renewal != owner.renewal_index:
                            self._send(404, b"Renewal not found")
                            return
                        if path.endswith(".p7b"):
                            if not owner.p7b_available:
                                self._send(404, b"Not available")
                                return
                            certs = [owner.root_cert, owner.issuing_cert] if owner.shuffle_p7b else [owner.issuing_cert, owner.root_cert]
                            p7b = pkcs7.serialize_certificates(certs, serialization.Encoding.PEM)
                            self._send(200, p7b, "application/x-pkcs7-certificates")
                            return
                        cer = owner.issuing_cert.public_bytes(serialization.Encoding.PEM)
                        self._send(200, cer, "application/pkix-cert")
                        return

                    with owner._lock:
                        entry = owner.requests.get(req_id)
                    if entry is None:
                        self._send(200, self._render_denied_html(req_id, "0x8009400f"))
                        return
                    if entry["status"] == "pending":
                        self._send(200, self._render_pending_html(req_id))
                        return
                    if entry["status"] == "denied":
                        self._send(200, self._render_denied_html(req_id, entry.get("hresult", "0x80094011")))
                        return

                    leaf = entry["cert"]
                    if owner.return_wrong_key:
                        # Sign an unrelated key to test SPKI mismatch protection.
                        bad_key = ec.generate_private_key(ec.SECP256R1())
                        bad_csr = (
                            x509.CertificateSigningRequestBuilder()
                            .subject_name(leaf.subject)
                            .sign(bad_key, hashes.SHA256())
                        )
                        leaf = sign_csr_with_ca(
                            bad_csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                            owner.issuing_key,
                            owner.issuing_cert,
                        )

                    if path.endswith(".p7b"):
                        if not owner.p7b_available:
                            self._send(404, b"p7b disabled")
                            return
                        # Deliberately put CA certs BEFORE leaf when shuffle_p7b=True!
                        bag = (
                            [owner.root_cert, owner.issuing_cert, leaf]
                            if owner.shuffle_p7b
                            else [leaf, owner.issuing_cert, owner.root_cert]
                        )
                        p7b = pkcs7.serialize_certificates(bag, serialization.Encoding.PEM)
                        self._send(200, p7b, "application/x-pkcs7-certificates")
                        return
                    self._send(200, leaf.public_bytes(serialization.Encoding.PEM), "application/pkix-cert")
                    return

                if path == "/certsrv/certfnsh.asp":
                    mode = (query.get("Mode") or [""])[0].lower()
                    req_id = (query.get("ReqID") or [""])[0]
                    if mode == "chkpnd":
                        with owner._lock:
                            entry = owner.requests.get(req_id)
                        if entry is None:
                            self._send(200, self._render_denied_html(req_id, "0x8009400f"))
                        elif entry["status"] == "issued":
                            self._send(200, self._render_issued_html(req_id))
                        elif entry["status"] == "pending":
                            self._send(200, self._render_pending_html(req_id))
                        else:
                            self._send(200, self._render_denied_html(req_id, entry.get("hresult", "0x80094011")))
                        return

                self._send(404, b"Not found")

            def do_POST(self):
                parsed = urlsplit(self.path)
                body = self._read_body()
                if self._handle_control("POST", parsed.path, body):
                    return
                if not self._check_auth():
                    return
                with owner._lock:
                    owner.request_log.append({"method": "POST", "path": self.path})
                if parsed.path != "/certsrv/certfnsh.asp":
                    self._send(404, b"Not found")
                    return

                form = parse_qs(body.decode("utf-8"), keep_blank_values=True)
                mode = (form.get("Mode") or [""])[0].lower()
                if mode != "newreq":
                    self._send(400, b"Unsupported Mode")
                    return
                csr_pem = (form.get("CertRequest") or [""])[0]
                attrib = (form.get("CertAttrib") or [""])[0]
                template = None
                for line in attrib.splitlines():
                    if line.lower().startswith("certificatetemplate:"):
                        template = line.split(":", 1)[1].strip()

                if owner.enterprise and template:
                    known = {name.lower() for name, _ in owner.templates}
                    if template.lower() not in known:
                        self._send(200, self._render_denied_html(None, "0x80094800"))
                        return

                if owner.default_disposition == "deny":
                    self._send(200, self._render_denied_html(None, owner.deny_hresult))
                    return

                with owner._lock:
                    owner.next_req_id += 1
                    req_id = str(owner.next_req_id)
                    if owner.default_disposition == "pending":
                        owner.requests[req_id] = {
                            "csr": csr_pem,
                            "template": template,
                            "status": "pending",
                            "cert": None,
                        }
                    else:
                        signed = sign_csr_with_ca(
                            csr_pem,
                            owner.issuing_key,
                            owner.issuing_cert,
                            override_subject_cn=owner.override_subject_cn,
                        )
                        owner.requests[req_id] = {
                            "csr": csr_pem,
                            "template": template,
                            "status": "issued",
                            "cert": signed,
                        }

                if owner.default_disposition == "pending":
                    self._send(200, self._render_pending_html(req_id))
                else:
                    self._send(200, self._render_issued_html(req_id))

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if self.use_tls:
            cert_path = Path(self._tmpdir.name) / "server.pem"
            key_path = Path(self._tmpdir.name) / "server.key"
            cert_bytes = self.tls_cert.public_bytes(serialization.Encoding.PEM)
            if not self.self_signed_tls:
                cert_bytes += self.issuing_cert.public_bytes(serialization.Encoding.PEM)
            cert_path.write_bytes(cert_bytes)
            key_path.write_bytes(
                self.tls_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        if self._prev_ntlm_env is None:
            os.environ.pop("NTLM_USER_FILE", None)
        else:
            os.environ["NTLM_USER_FILE"] = self._prev_ntlm_env
        self._tmpdir.cleanup()

    def __enter__(self) -> "MockCertSrvServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.close()


if __name__ == "__main__":
    import argparse
    import signal
    import time

    parser = argparse.ArgumentParser(description="Run local mock AD CS /certsrv server")
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--auth", choices=("ntlm", "basic"), default="ntlm")
    parser.add_argument("--locale", choices=("en", "de"), default="en")
    parser.add_argument("--disposition", choices=("issue", "pending", "deny"), default="issue")
    parser.add_argument("--ready-file", type=Path)
    args = parser.parse_args()

    srv = MockCertSrvServer(
        use_tls=args.tls,
        auth_mode=args.auth,
        locale=args.locale,
        default_disposition=args.disposition,
        enable_control_api=True,
    ).start()
    info = {
        "url": srv.base_url,
        "control_url": srv.control_url,
        "username": f"{srv.domain}\\{srv.username}",
        "password": srv.password,
        "ca_chain_pem": srv.ca_chain_pem,
    }
    if args.ready_file:
        args.ready_file.write_text(json.dumps(info), encoding="utf-8")
    else:
        print(json.dumps(info), flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        while not stop.is_set():
            time.sleep(0.1)
    finally:
        srv.close()
