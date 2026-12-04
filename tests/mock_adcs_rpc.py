"""Real loopback mock Active Directory LDAPv3 + SMB2/DCE-RPC [MS-ICPR] test servers.

No monkeypatching: speaks real ASN.1 BER LDAPv3 (SASL GSS-SPNEGO NTLMv2 sign/seal,
LDAPS TLS + RFC 5929 CBT, StartTLS + CBT), real SMB2 (via smbprotocol structs),
real DCE/RPC v5 (Bind/BindAck/Auth3/Request/Response with NTLMSSP PKT_PRIVACY),
and real NDR32 ICertPassage::CertServerRequest.

Strictly neutral synthetic test data only.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import os
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import threading
import traceback
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from pyasn1.codec.ber import encoder as ber_encoder
from pyasn1.type import univ
from smbprotocol.connection import (
    Capabilities,
    Dialects,
    SMB2NegotiateRequest,
    SMB2NegotiateResponse,
    SecurityMode,
)
from smbprotocol.exceptions import NtStatus
from smbprotocol.header import Commands, SMB2HeaderRequest, SMB2HeaderResponse, Smb2Flags
from smbprotocol.open import (
    SMB2CloseRequest,
    SMB2CloseResponse,
    SMB2CreateRequest,
    SMB2CreateResponse,
    SMB2ReadRequest,
    SMB2ReadResponse,
    SMB2WriteRequest,
    SMB2WriteResponse,
)
from smbprotocol.session import (
    SMB2Logoff,
    SMB2SessionSetupRequest,
    SMB2SessionSetupResponse,
    SessionFlags,
)
from smbprotocol.tree import (
    SMB2IOCTLRequest,
    SMB2IOCTLResponse,
    SMB2TreeConnectRequest,
    SMB2TreeConnectResponse,
    SMB2TreeDisconnect,
    SMB2ValidateNegotiateInfoResponse,
    ShareCapabilities,
    ShareFlags,
    ShareType,
)
import spnego
from spnego.exceptions import SpnegoError
from spnego.iov import BufferType

from switchlab.adcs_ldap import (
    CLIENT_AUTH_EKU_OID,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_PEND_ALL_REQUESTS,
    LDAP_INVALID_CREDENTIALS,
    LDAP_PAGED_RESULTS_OID,
    LDAP_SASL_BIND_IN_PROGRESS,
    LDAP_STARTTLS_OID,
    LDAP_STRONG_AUTH_REQUIRED,
    LDAP_SUCCESS,
    LDAP_UNWILLING_TO_PERFORM,
    _ber_int,
    _ber_wrap,
    _decode_ldap_message,
    _encode_ldap_message,
    _parse_ber_children,
    _parse_ber_tlv,
)
from switchlab.adcs_rpc import (
    CR_DISP_DENIED,
    CR_DISP_ISSUED,
    CR_DISP_UNDER_SUBMISSION,
    ICERTPASSAGE_UUID,
    NDR32_UUID,
    NTLM_SIG_LENGTH,
    PFC_FIRST_FRAG,
    PFC_LAST_FRAG,
    PFC_SUPPORT_HEADER_SIGN,
    PTYPE_AUTH3,
    PTYPE_BIND,
    PTYPE_BIND_ACK,
    PTYPE_BIND_NAK,
    PTYPE_FAULT,
    PTYPE_REQUEST,
    PTYPE_RESPONSE,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    RPC_C_AUTHN_WINNT,
    _align4,
    _build_common_header,
    _build_sec_trailer,
    _pack_certtransblob,
    _unpack_certtransblob,
)
from mock_certsrv import _cbt_for_cert, make_server_cert, sign_csr_with_ca


def make_ad_ca_cert(
    common_name: str,
    *,
    dc_parts: tuple[str, ...] = ("corp", "example"),
    issuer_key=None,
    issuer_cert=None,
    critical_basic_constraints: bool = True,
):
    """Create a synthetic AD CS CA cert with DC= RDNs matching real Windows Enterprise CAs."""
    key = ec.generate_private_key(ec.SECP256R1())
    # ASN.1 Name stores top-level DC first (example, corp, CN=...) so RFC4514 reads CN=...,DC=corp,DC=example.
    attrs = [x509.NameAttribute(NameOID.DOMAIN_COMPONENT, dc) for dc in reversed(dc_parts)]
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    subject = x509.Name(attrs)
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


DEFAULT_AD_TEMPLATES: list[dict] = [
    {
        "cn": "User",
        "displayName": "User",
        "schema_version": 1,
        # Signed negative 32-bit int matching real AD CS CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH | ...
        "name_flag": -2113929216,
        "enroll_flag": 0,
        "ekus": [CLIENT_AUTH_EKU_OID, "1.3.6.1.5.5.7.3.4"],
    },
    {
        "cn": "Machine",
        "displayName": "Computer",
        "schema_version": 2,
        "name_flag": 0x10000000,  # CT_FLAG_SUBJECT_ALT_REQUIRE_DNS (no enrollee-supplied subject)
        "enroll_flag": 0,
        "ekus": [CLIENT_AUTH_EKU_OID, "1.3.6.1.5.5.7.3.1"],
    },
    {
        "cn": "WorkstationEapTls",
        "displayName": "Workstation EAP-TLS",
        "schema_version": 3,
        "name_flag": CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
        "enroll_flag": 0,
        "ekus": [CLIENT_AUTH_EKU_OID],
    },
    {
        "cn": "ManagedClientV4",
        "displayName": "Managed Client V4 (Approval)",
        "schema_version": 4,
        "name_flag": CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
        "enroll_flag": CT_FLAG_PEND_ALL_REQUESTS,
        "ekus": [CLIENT_AUTH_EKU_OID],
    },
    {
        "cn": "WebServer",
        "displayName": "Web Server",
        "schema_version": 2,
        "name_flag": CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
        "enroll_flag": 0,
        "ekus": ["1.3.6.1.5.5.7.3.1"],  # Server Auth only (no Client Auth)
    },
]


# ---------------------------------------------------------------------------
# Mock AD LDAPv3 Server (SASL GSS-SPNEGO sign/seal, LDAPS + CBT, StartTLS + CBT)
# ---------------------------------------------------------------------------


def _encode_ldap_result(tag_byte: int, msg_id: int, rc: int, diag: str = "", server_sasl_creds: bytes | None = None, controls_ber: bytes | None = None) -> bytes:
    body = (
        ber_encoder.encode(univ.Enumerated(rc))
        + ber_encoder.encode(univ.OctetString(b""))
        + ber_encoder.encode(univ.OctetString(diag.encode("utf-8")))
    )
    if server_sasl_creds is not None:
        # [CONTEXT 7] PRIMITIVE OCTET STRING (serverSaslCreds)
        body += _ber_wrap(0x87, server_sasl_creds)
    return _encode_ldap_message(msg_id, _ber_wrap(tag_byte, body), controls_ber=controls_ber)


def _encode_search_entry(msg_id: int, dn: str, attrs: dict[str, list[bytes]]) -> bytes:
    attr_blobs = bytearray()
    for name, vals in attrs.items():
        val_set = b"".join(ber_encoder.encode(univ.OctetString(v)) for v in vals)
        partial = ber_encoder.encode(univ.OctetString(name.encode("ascii"))) + _ber_wrap(0x31, val_set)
        attr_blobs.extend(_ber_wrap(0x30, partial))
    entry_body = ber_encoder.encode(univ.OctetString(dn.encode("utf-8"))) + _ber_wrap(0x30, bytes(attr_blobs))
    return _encode_ldap_message(msg_id, _ber_wrap(0x64, entry_body))


def encode_windows_sid(sid: str) -> bytes:
    """Encode a 'S-1-5-21-...' Windows SID into binary [MS-DTYP] §2.4.2.2 format."""
    parts = sid.strip().split("-")
    assert parts[0] == "S" and len(parts) >= 3
    rev = int(parts[1])
    auth = int(parts[2])
    subs = [int(p) for p in parts[3:]]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def _eval_ldap_filter(elem, attrs: dict[str, list[bytes]]) -> bool:
    """Evaluate RFC 4511 BER Filter (and/or/not/equality/present) against an entry's attributes."""
    lower_map: dict[str, list[str]] = {}
    for k, vals in attrs.items():
        lk = k.lower().split(";", 1)[0]
        lower_map.setdefault(lk, []).extend(v.decode("utf-8", errors="ignore").lower() for v in vals)
    if elem.tag_class == 2 and elem.tag_num == 0:  # AND
        return all(_eval_ldap_filter(child, attrs) for child in _parse_ber_children(elem.value))
    if elem.tag_class == 2 and elem.tag_num == 1:  # OR
        return any(_eval_ldap_filter(child, attrs) for child in _parse_ber_children(elem.value))
    if elem.tag_class == 2 and elem.tag_num == 2:  # NOT
        children = _parse_ber_children(elem.value)
        return not _eval_ldap_filter(children[0], attrs) if children else True
    if elem.tag_class == 2 and elem.tag_num == 3:  # equalityMatch
        parts = _parse_ber_children(elem.value)
        if len(parts) < 2:
            return False
        attr_name = parts[0].value.decode("utf-8", errors="ignore").lower()
        target = parts[1].value.decode("utf-8", errors="ignore").lower()
        return target in lower_map.get(attr_name, ())
    if elem.tag_class == 2 and elem.tag_num == 7:  # present
        attr_name = elem.value.decode("utf-8", errors="ignore").lower()
        return bool(lower_map.get(attr_name))
    return True


class MockAdLdapServer:
    """Real loopback TCP/TLS AD LDAPv3 server for testing adcs_ldap.py."""

    def __init__(
        self,
        *,
        mode: str = "sasl",  # "sasl" | "ldaps" | "starttls"
        domain: str = "LAB",
        ad_domain: str = "corp.example",
        dc_dns: str = "dc01.corp.example",
        username: str = "enroll-svc",
        password: str = "SyntheticLabPass!99",
        ca_name: str = "corp-DC01-CA",
        ca_dns: str = "ca.corp.example",
        extra_cas: list[dict] | None = None,
        templates: list[dict] | None = None,
        directory_objects: list[dict] | None = None,
        template_page_size: int | None = None,
        binary_attr_options: bool = False,
        root_key=None,
        root_cert=None,
        issuing_key=None,
        issuing_cert=None,
        legacy_adcs_ca: bool = False,
        require_cbt: bool = True,
        require_signing: bool = True,
        self_signed_tls: bool = False,
        tls_dns_name: str = "localhost",
        tls_ip: str | None = "127.0.0.1",
        ntlm_user_file: Path | None = None,
    ):
        self.mode = mode
        self.domain = domain
        self.ad_domain = ad_domain
        self.dc_dns = dc_dns
        self.username = username
        self.password = password
        self.ca_name = ca_name
        self.ca_dns = ca_dns
        self.templates = list(templates) if templates is not None else [dict(t) for t in DEFAULT_AD_TEMPLATES]
        self.directory_objects = list(directory_objects) if directory_objects is not None else []
        self.template_page_size = template_page_size
        self.binary_attr_options = binary_attr_options
        self.require_cbt = require_cbt
        self.require_signing = require_signing

        dc_parts = tuple(ad_domain.split("."))
        self.default_dn = ",".join(f"DC={p}" for p in dc_parts)
        self.config_dn = f"CN=Configuration,{self.default_dn}"

        if root_key is None or root_cert is None:
            self.root_key, self.root_cert = make_ad_ca_cert(
                "Lab Root CA",
                dc_parts=dc_parts,
                critical_basic_constraints=not legacy_adcs_ca,
            )
        else:
            self.root_key, self.root_cert = root_key, root_cert
        if issuing_key is None or issuing_cert is None:
            self.issuing_key, self.issuing_cert = make_ad_ca_cert(
                ca_name,
                dc_parts=dc_parts,
                issuer_key=self.root_key,
                issuer_cert=self.root_cert,
                critical_basic_constraints=not legacy_adcs_ca,
            )
        else:
            self.issuing_key, self.issuing_cert = issuing_key, issuing_cert

        self.extra_cas = extra_cas or []
        self.tls_key, self.tls_cert = make_server_cert(
            self.issuing_key,
            self.issuing_cert,
            dns_name=tls_dns_name,
            ip_str=tls_ip,
            self_signed=self_signed_tls,
        )
        self.server_cbt = _cbt_for_cert(self.tls_cert) if mode in ("ldaps", "starttls") else None

        self._tmpdir = tempfile.TemporaryDirectory(prefix="mock-ad-ldap-")
        self._own_ntlm_file = ntlm_user_file is None
        self._ntlm_user_file = ntlm_user_file or (Path(self._tmpdir.name) / "ntlm_users")
        if self._own_ntlm_file:
            lines = [
                f"{self.domain}:{self.username}:{self.password}",
                f":{self.username}@{self.ad_domain}:{self.password}",
                f":{self.username}:{self.password}",
            ]
            self._ntlm_user_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._prev_ntlm_env: str | None = None

        self._ssl_ctx: ssl.SSLContext | None = None
        if mode in ("ldaps", "starttls"):
            cert_file = Path(self._tmpdir.name) / "ldap.crt"
            key_file = Path(self._tmpdir.name) / "ldap.key"
            cert_file.write_bytes(
                self.tls_cert.public_bytes(serialization.Encoding.PEM)
                + self.issuing_cert.public_bytes(serialization.Encoding.PEM)
            )
            key_file.write_bytes(
                self.tls_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
            self._ssl_ctx = ctx

        self._lock = threading.Lock()
        self.sasl_binds = 0
        self.starttls_upgrades = 0
        self.sealed_searches = 0
        self.tls_searches = 0
        self._srv_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0

    @property
    def ca_chain_pem(self) -> str:
        return (
            self.issuing_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
            + self.root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        )

    def start(self) -> "MockAdLdapServer":
        if self._own_ntlm_file:
            self._prev_ntlm_env = os.environ.get("NTLM_USER_FILE")
            os.environ["NTLM_USER_FILE"] = str(self._ntlm_user_file)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.2)
        self.port = srv.getsockname()[1]
        self._srv_sock = srv
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        if self._own_ntlm_file:
            if self._prev_ntlm_env is None:
                os.environ.pop("NTLM_USER_FILE", None)
            else:
                os.environ["NTLM_USER_FILE"] = self._prev_ntlm_env
        self._tmpdir.cleanup()

    def __enter__(self) -> "MockAdLdapServer":
        return self.start()

    def __exit__(self, *args) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        assert self._srv_sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

    def _recv_exact(self, sock, n: int) -> bytes | None:
        out = bytearray()
        while len(out) < n:
            chunk = sock.recv(n - len(out))
            if not chunk:
                return None
            out.extend(chunk)
        return bytes(out)

    def _read_ber_from_buf(self, buf: bytearray) -> bytes | None:
        if len(buf) < 2:
            return None
        idx = 1
        if (buf[0] & 0x1F) == 0x1F:
            while idx < len(buf) and (buf[idx] & 0x80):
                idx += 1
            idx += 1
        if idx >= len(buf):
            return None
        lb = buf[idx]
        idx += 1
        if lb < 0x80:
            length = lb
        else:
            num = lb & 0x7F
            if idx + num > len(buf):
                return None
            length = int.from_bytes(buf[idx : idx + num], "big")
            idx += num
        total = idx + length
        if len(buf) < total:
            return None
        msg = bytes(buf[:total])
        del buf[:total]
        return msg

    def _handle_client(self, raw_sock: socket.socket) -> None:
        sock: socket.socket | ssl.SSLSocket = raw_sock
        sock.settimeout(5.0)
        is_tls = False
        sealed = False
        spnego_ctx = None
        bound = False
        plain_buf = bytearray()

        def send_msg(data: bytes) -> None:
            if sealed:
                assert spnego_ctx is not None
                wrapped = spnego_ctx.wrap(data).data
                sock.sendall(struct.pack(">I", len(wrapped)) + wrapped)
            else:
                sock.sendall(data)

        def recv_msg() -> bytes | None:
            while True:
                ready = self._read_ber_from_buf(plain_buf)
                if ready is not None:
                    return ready
                if sealed:
                    hdr = self._recv_exact(sock, 4)
                    if not hdr:
                        return None
                    flen = struct.unpack(">I", hdr)[0]
                    frame = self._recv_exact(sock, flen)
                    if not frame:
                        return None
                    assert spnego_ctx is not None
                    plain_buf.extend(spnego_ctx.unwrap(frame).data)
                else:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return None
                    plain_buf.extend(chunk)

        try:
            if self.mode == "ldaps":
                assert self._ssl_ctx is not None
                sock = self._ssl_ctx.wrap_socket(raw_sock, server_side=True)
                sock.settimeout(5.0)
                is_tls = True

            while not self._stop.is_set():
                raw = recv_msg()
                if raw is None:
                    break
                msg_id, op, controls = _decode_ldap_message(raw)
                # UnbindRequest ([APPLICATION 2])
                if op.tag_class == 1 and op.tag_num == 2:
                    break
                # ExtendedRequest ([APPLICATION 23]) -> StartTLS
                if op.tag_class == 1 and op.tag_num == 23:
                    elems = _parse_ber_children(op.value)
                    oid = elems[0].value.decode("ascii", errors="ignore") if elems else ""
                    if oid == LDAP_STARTTLS_OID and self.mode == "starttls" and self._ssl_ctx is not None and not is_tls:
                        send_msg(_encode_ldap_result(0x78, msg_id, LDAP_SUCCESS))
                        sock = self._ssl_ctx.wrap_socket(sock, server_side=True)
                        sock.settimeout(5.0)
                        is_tls = True
                        with self._lock:
                            self.starttls_upgrades += 1
                    else:
                        send_msg(_encode_ldap_result(0x78, msg_id, LDAP_UNWILLING_TO_PERFORM, "StartTLS not available"))
                    continue
                # BindRequest ([APPLICATION 0])
                if op.tag_class == 1 and op.tag_num == 0:
                    elems = _parse_ber_children(op.value)
                    auth_elem = elems[2] if len(elems) >= 3 else None
                    if auth_elem is None or auth_elem.tag_class != 2 or auth_elem.tag_num != 3:
                        send_msg(_encode_ldap_result(0x61, msg_id, LDAP_STRONG_AUTH_REQUIRED, "SASL GSS-SPNEGO required"))
                        continue
                    sasl_parts = _parse_ber_children(auth_elem.value)
                    mech = sasl_parts[0].value.decode("ascii", errors="ignore") if sasl_parts else ""
                    creds = sasl_parts[1].value if len(sasl_parts) >= 2 else b""
                    if mech != "GSS-SPNEGO":
                        send_msg(_encode_ldap_result(0x61, msg_id, LDAP_UNWILLING_TO_PERFORM, "Unsupported SASL mechanism"))
                        continue
                    if spnego_ctx is None:
                        cbt = self.server_cbt if (is_tls and self.require_cbt) else None
                        spnego_ctx = spnego.server(
                            hostname=self.dc_dns,
                            service="ldap",
                            protocol="negotiate",
                            channel_bindings=cbt,
                        )
                    try:
                        out_tok = spnego_ctx.step(creds)
                    except SpnegoError:
                        spnego_ctx = None
                        send_msg(_encode_ldap_result(0x61, msg_id, LDAP_INVALID_CREDENTIALS, "Invalid credentials or CBT mismatch"))
                        continue
                    if not spnego_ctx.complete:
                        send_msg(_encode_ldap_result(0x61, msg_id, LDAP_SASL_BIND_IN_PROGRESS, server_sasl_creds=out_tok))
                    else:
                        # Check AD's real rule: forbid SASL sign/seal over TLS, require sign/seal over plaintext if enforced.
                        has_sign_or_seal = bool(
                            spnego_ctx.context_attr & (spnego.ContextReq.integrity | spnego.ContextReq.confidentiality)
                        )
                        if is_tls and has_sign_or_seal:
                            spnego_ctx = None
                            send_msg(
                                _encode_ldap_result(
                                    0x61,
                                    msg_id,
                                    LDAP_UNWILLING_TO_PERFORM,
                                    "Cannot negotiate SASL signing/sealing over TLS",
                                )
                            )
                            continue
                        if not is_tls and self.require_signing and not has_sign_or_seal:
                            spnego_ctx = None
                            send_msg(
                                _encode_ldap_result(
                                    0x61,
                                    msg_id,
                                    LDAP_STRONG_AUTH_REQUIRED,
                                    "LDAP signing is required on port 389",
                                )
                            )
                            continue
                        send_msg(_encode_ldap_result(0x61, msg_id, LDAP_SUCCESS, server_sasl_creds=out_tok or None))
                        bound = True
                        if not is_tls and has_sign_or_seal:
                            sealed = True
                        with self._lock:
                            self.sasl_binds += 1
                    continue

                # SearchRequest ([APPLICATION 3])
                if op.tag_class == 1 and op.tag_num == 3:
                    if not bound:
                        send_msg(_encode_ldap_result(0x65, msg_id, LDAP_STRONG_AUTH_REQUIRED, "Bind required"))
                        continue
                    with self._lock:
                        if sealed:
                            self.sealed_searches += 1
                        elif is_tls:
                            self.tls_searches += 1
                    s_elems = _parse_ber_children(op.value)
                    base_dn = s_elems[0].value.decode("utf-8", errors="replace")
                    size_limit = int.from_bytes(s_elems[3].value, "big", signed=True) if len(s_elems) > 3 and s_elems[3].value else 0
                    filter_elem = s_elems[6] if len(s_elems) > 6 else None
                    entries = self._search_entries(base_dn, filter_elem=filter_elem)
                    # Handle paged control cookie (optional multi-page split for templates).
                    req_cookie = b""
                    has_paged = False
                    if controls:
                        for c in controls:
                            cparts = _parse_ber_children(c.value)
                            if cparts and cparts[0].value.decode("ascii", errors="ignore") == LDAP_PAGED_RESULTS_OID:
                                has_paged = True
                                if len(cparts) >= 2 and cparts[-1].value:
                                    inner_seq, _ = _parse_ber_tlv(cparts[-1].value, 0)
                                    inner_parts = _parse_ber_children(inner_seq.value)
                                    if len(inner_parts) >= 2:
                                        req_cookie = inner_parts[1].value
                    next_cookie = b""
                    if has_paged and self.template_page_size and base_dn.lower().startswith("cn=certificate templates,"):
                        start = int(req_cookie.decode("ascii")) if req_cookie else 0
                        end = start + self.template_page_size
                        if end < len(entries):
                            next_cookie = str(end).encode("ascii")
                        entries = entries[start:end]
                    rc_done = LDAP_SUCCESS
                    if size_limit > 0 and len(entries) > size_limit:
                        entries = entries[:size_limit]
                        rc_done = 4  # sizeLimitExceeded
                    for dn, attrs in entries:
                        send_msg(_encode_search_entry(msg_id, dn, attrs))
                    done_ctrl = None
                    if has_paged:
                        val = _ber_wrap(0x30, ber_encoder.encode(univ.Integer(0)) + ber_encoder.encode(univ.OctetString(next_cookie)))
                        done_ctrl = _ber_wrap(
                            0x30,
                            ber_encoder.encode(univ.OctetString(LDAP_PAGED_RESULTS_OID.encode("ascii")))
                            + ber_encoder.encode(univ.Boolean(False))
                            + ber_encoder.encode(univ.OctetString(val)),
                        )
                    send_msg(_encode_ldap_result(0x65, msg_id, rc_done, controls_ber=done_ctrl))
        except Exception:
            self.last_error = traceback.format_exc()
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _search_entries(self, base_dn: str, *, filter_elem=None) -> list[tuple[str, dict[str, list[bytes]]]]:
        dn_l = base_dn.lower().strip()
        if dn_l == "":
            return [
                (
                    "",
                    {
                        "configurationNamingContext": [self.config_dn.encode("utf-8")],
                        "defaultNamingContext": [self.default_dn.encode("utf-8")],
                        "dnsHostName": [self.dc_dns.encode("utf-8")],
                    },
                )
            ]
        if dn_l.startswith("cn=enrollment services,"):
            cert_attr = "cACertificate;binary" if self.binary_attr_options else "cACertificate"
            tpl_attr = "certificateTemplates;range=0-1499" if self.binary_attr_options else "certificateTemplates"
            pub_names = [t["cn"].encode("utf-8") for t in self.templates if t.get("published", True)]
            entries = [
                (
                    f"CN={self.ca_name},{base_dn}",
                    {
                        "cn": [self.ca_name.encode("utf-8")],
                        "dNSHostName": [self.ca_dns.encode("utf-8")],
                        cert_attr: [self.issuing_cert.public_bytes(serialization.Encoding.DER)],
                        tpl_attr: pub_names,
                    },
                )
            ]
            for extra in self.extra_cas:
                extra_attrs: dict[str, list[bytes]] = {
                    "cn": [extra["name"].encode("utf-8")],
                    "dNSHostName": [extra["dns_hostname"].encode("utf-8")],
                    tpl_attr: [t.encode("utf-8") for t in extra.get("templates", ["User"])],
                }
                if extra.get("has_ca_certificate", True):
                    extra_attrs[cert_attr] = [self.issuing_cert.public_bytes(serialization.Encoding.DER)]
                entries.append((f"CN={extra['name']},{base_dn}", extra_attrs))
            return entries
        if dn_l.startswith("cn=certification authorities,"):
            cert_attr = "cACertificate;binary" if self.binary_attr_options else "cACertificate"
            return [
                (
                    f"CN=Lab Root CA,{base_dn}",
                    {
                        "cn": [b"Lab Root CA"],
                        cert_attr: [self.root_cert.public_bytes(serialization.Encoding.DER)],
                    },
                )
            ]
        if dn_l.startswith("cn=aia,"):
            cert_attr = "cACertificate;binary" if self.binary_attr_options else "cACertificate"
            return [
                (
                    f"CN={self.ca_name},{base_dn}",
                    {
                        "cn": [self.ca_name.encode("utf-8")],
                        cert_attr: [self.issuing_cert.public_bytes(serialization.Encoding.DER)],
                    },
                )
            ]
        if dn_l.startswith("cn=certificate templates,"):
            out: list[tuple[str, dict[str, list[bytes]]]] = []
            for tpl in self.templates:
                attrs: dict[str, list[bytes]] = {
                    "cn": [tpl["cn"].encode("utf-8")],
                    "displayName": [tpl.get("displayName", tpl["cn"]).encode("utf-8")],
                    "msPKI-Template-Schema-Version": [str(tpl.get("schema_version", 2)).encode("ascii")],
                    "msPKI-Certificate-Name-Flag": [str(tpl.get("name_flag", 0)).encode("ascii")],
                    "msPKI-Enrollment-Flag": [str(tpl.get("enroll_flag", 0)).encode("ascii")],
                }
                if tpl.get("ekus"):
                    attrs["pKIExtendedKeyUsage"] = [oid.encode("ascii") for oid in tpl["ekus"]]
                if tpl.get("app_policies"):
                    attrs["msPKI-Certificate-Application-Policy"] = [oid.encode("ascii") for oid in tpl["app_policies"]]
                out.append((f"CN={tpl['cn']},{base_dn}", attrs))
            return out
        if dn_l == self.default_dn.lower():
            out = []
            for obj in self.directory_objects:
                dn = obj["dn"]
                attrs = {
                    "distinguishedName": [dn.encode("utf-8")],
                    "objectClass": [oc.encode("utf-8") for oc in obj.get("objectClass", ["top", "person", "organizationalPerson", "user"])],
                }
                for field_name in ("cn", "sAMAccountName", "userPrincipalName", "dNSHostName", "mail"):
                    if obj.get(field_name):
                        attrs[field_name] = [str(obj[field_name]).encode("utf-8")]
                if obj.get("objectSid"):
                    sid_val = obj["objectSid"]
                    attrs["objectSid"] = [sid_val if isinstance(sid_val, bytes) else encode_windows_sid(sid_val)]
                if filter_elem is None or _eval_ldap_filter(filter_elem, attrs):
                    out.append((dn, attrs))
            return out
        return []


# ---------------------------------------------------------------------------
# Mock SMB2 + DCE/RPC v5 + NDR32 [MS-ICPR] Server
# ---------------------------------------------------------------------------


def _decode_ndr_request_stub(stub: bytes) -> tuple[int, str | None, int, str, bytes]:
    """Decode NDR32 CertServerRequest stub -> (flags, authority, req_id, attribs_text, csr_der)."""
    flags = struct.unpack_from("<I", stub, 0)[0]
    off = 4
    auth_ref = struct.unpack_from("<I", stub, off)[0]
    off += 4
    authority: str | None = None
    if auth_ref != 0:
        max_cnt, str_off, act_cnt = struct.unpack_from("<III", stub, off)
        off += 12
        raw_u16 = stub[off : off + act_cnt * 2]
        off = _align4(off + act_cnt * 2)
        authority = raw_u16.decode("utf-16-le", errors="replace").rstrip("\x00")
    req_id = struct.unpack_from("<I", stub, off)[0]
    off += 4
    attribs_bytes, off = _unpack_certtransblob(stub, off)
    csr_der, off = _unpack_certtransblob(stub, off)
    attribs_text = ""
    if attribs_bytes:
        trimmed = attribs_bytes[: len(attribs_bytes) - (len(attribs_bytes) % 2)]
        attribs_text = trimmed.decode("utf-16-le", errors="replace").rstrip("\x00")
    return flags, authority, req_id, attribs_text, csr_der


def _encode_ndr_response_stub(
    *,
    request_id: int,
    disposition: int,
    cert_chain_blob: bytes,
    encoded_cert_blob: bytes,
    disposition_message: str,
    hresult: int,
) -> bytes:
    buf = bytearray()
    buf.extend(struct.pack("<II", request_id & 0xFFFFFFFF, disposition & 0xFFFFFFFF))
    _pack_certtransblob(buf, cert_chain_blob, referent_id=0x00020000)
    _pack_certtransblob(buf, encoded_cert_blob, referent_id=0x00020004)
    msg_bytes = (disposition_message + "\x00").encode("utf-16-le") if disposition_message else b""
    _pack_certtransblob(buf, msg_bytes, referent_id=0x00020008)
    buf.extend(struct.pack("<I", hresult & 0xFFFFFFFF))
    return bytes(buf)


class MockAdcsRpcServer:
    """Real loopback TCP SMB2 + DCE/RPC v5 + NTLMSSP PKT_PRIVACY + MS-ICPR server."""

    def __init__(
        self,
        *,
        domain: str = "LAB",
        ad_domain: str = "corp.example",
        username: str = "enroll-svc",
        password: str = "SyntheticLabPass!99",
        ca_name: str = "corp-DC01-CA",
        root_key=None,
        root_cert=None,
        issuing_key=None,
        issuing_cert=None,
        templates: list[dict] | None = None,
        default_disposition: str = "issue",  # "issue" | "pending" | "deny"
        deny_hresult: int = 0x80094800,
        deny_message: str = "Denied by CA policy module",
        override_subject_cn: str | None = None,
        return_wrong_key: bool = False,
        pipe_missing: bool = False,
        support_header_sign: bool = True,
        fragment_response_bytes: int | None = None,
        ntlm_user_file: Path | None = None,
    ):
        self.domain = domain
        self.ad_domain = ad_domain
        self.username = username
        self.password = password
        self.ca_name = ca_name
        self.templates = list(templates) if templates is not None else [dict(t) for t in DEFAULT_AD_TEMPLATES]
        self.default_disposition = default_disposition
        self.deny_hresult = deny_hresult
        self.deny_message = deny_message
        self.override_subject_cn = override_subject_cn
        self.return_wrong_key = return_wrong_key
        self.pipe_missing = pipe_missing
        self.support_header_sign = support_header_sign
        self.fragment_response_bytes = fragment_response_bytes

        dc_parts = tuple(ad_domain.split("."))
        if root_key is None or root_cert is None:
            self.root_key, self.root_cert = make_ad_ca_cert("Lab Root CA", dc_parts=dc_parts)
        else:
            self.root_key, self.root_cert = root_key, root_cert
        if issuing_key is None or issuing_cert is None:
            self.issuing_key, self.issuing_cert = make_ad_ca_cert(
                ca_name,
                dc_parts=dc_parts,
                issuer_key=self.root_key,
                issuer_cert=self.root_cert,
            )
        else:
            self.issuing_key, self.issuing_cert = issuing_key, issuing_cert

        self._tmpdir = tempfile.TemporaryDirectory(prefix="mock-adcs-rpc-")
        self._own_ntlm_file = ntlm_user_file is None
        self._ntlm_user_file = ntlm_user_file or (Path(self._tmpdir.name) / "ntlm_users")
        if self._own_ntlm_file:
            lines = [
                f"{self.domain}:{self.username}:{self.password}",
                f":{self.username}@{self.ad_domain}:{self.password}",
                f":{self.username}:{self.password}",
            ]
            self._ntlm_user_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._prev_ntlm_env: str | None = None

        self._lock = threading.Lock()
        self.next_req_id = 100
        self.requests: dict[int, dict] = {}
        self.rpc_binds = 0
        self.rpc_calls = 0
        self.signed_smb_requests = 0
        self.last_authority: str | None = None
        self.last_template: str | None = None
        self.last_rpc_principal: str | None = None
        self.last_csr_der: bytes | None = None
        self.last_error: str | None = None

        self._srv_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0

    def approve(self, req_id: int | str) -> None:
        with self._lock:
            entry = self.requests[int(req_id)]
            entry["status"] = "issued"
            if entry["cert"] is None:
                entry["cert"] = self._sign_der_csr(entry["csr_der"], entry["template"])

    def deny(self, req_id: int | str, hresult: int = 0x80094011, message: str = "Denied by CA administrator") -> None:
        with self._lock:
            entry = self.requests[int(req_id)]
            entry["status"] = "denied"
            entry["hresult"] = hresult
            entry["message"] = message

    def _sign_der_csr(self, csr_der: bytes, template: str | None) -> x509.Certificate:
        csr_obj = x509.load_der_x509_csr(csr_der)
        csr_pem = csr_obj.public_bytes(serialization.Encoding.PEM).decode("ascii")
        # If template has enrollee_supplies_subject=False and no explicit override set, simulate AD CS override.
        cn_override = self.override_subject_cn
        if cn_override is None and template:
            tpl_meta = next((t for t in self.templates if t["cn"].lower() == template.lower()), None)
            if tpl_meta and not (int(tpl_meta.get("name_flag", 0)) & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT):
                cn_override = self.username
        if self.return_wrong_key:
            wrong_key = ec.generate_private_key(ec.SECP256R1())
            wrong_csr = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(csr_obj.subject)
                .sign(wrong_key, hashes.SHA256())
            )
            csr_pem = wrong_csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return sign_csr_with_ca(
            csr_pem,
            self.issuing_key,
            self.issuing_cert,
            override_subject_cn=cn_override,
        )

    def _make_p7b_chain(self, leaf: x509.Certificate) -> bytes:
        # Deliberately put root & issuing ahead of leaf to prove client leaf-first ordering!
        return pkcs7.serialize_certificates(
            [self.root_cert, self.issuing_cert, leaf],
            serialization.Encoding.DER,
        )

    def start(self) -> "MockAdcsRpcServer":
        if self._own_ntlm_file:
            self._prev_ntlm_env = os.environ.get("NTLM_USER_FILE")
            os.environ["NTLM_USER_FILE"] = str(self._ntlm_user_file)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.2)
        self.port = srv.getsockname()[1]
        self._srv_sock = srv
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        if self._own_ntlm_file:
            if self._prev_ntlm_env is None:
                os.environ.pop("NTLM_USER_FILE", None)
            else:
                os.environ["NTLM_USER_FILE"] = self._prev_ntlm_env
        self._tmpdir.cleanup()

    def __enter__(self) -> "MockAdcsRpcServer":
        return self.start()

    def __exit__(self, *args) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        assert self._srv_sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_smb_conn, args=(conn,), daemon=True).start()

    def _recv_exact(self, sock: socket.socket, n: int) -> bytes | None:
        out = bytearray()
        while len(out) < n:
            chunk = sock.recv(n - len(out))
            if not chunk:
                return None
            out.extend(chunk)
        return bytes(out)

    def _send_smb_response(
        self,
        sock: socket.socket,
        req_hdr: SMB2HeaderRequest,
        payload: bytes,
        status: int = NtStatus.STATUS_SUCCESS,
        session_id: int | None = None,
        tree_id: int | None = None,
        signing_key: bytes | None = None,
    ) -> None:
        resp = SMB2HeaderResponse()
        resp["command"] = req_hdr["command"].get_value()
        resp["status"] = status
        resp["credit_response"] = max(1, req_hdr["credit_request"].get_value() or 1)
        flags = Smb2Flags.SMB2_FLAGS_SERVER_TO_REDIR
        if signing_key is not None:
            flags |= Smb2Flags.SMB2_FLAGS_SIGNED
        resp["flags"] = flags
        resp["message_id"] = req_hdr["message_id"].get_value()
        resp["tree_id"] = tree_id if tree_id is not None else req_hdr["tree_id"].get_value()
        resp["session_id"] = session_id if session_id is not None else req_hdr["session_id"].get_value()
        resp["data"] = payload
        raw = bytearray(resp.pack())
        if signing_key is not None:
            raw[48:64] = b"\x00" * 16
            sig = hmac.new(signing_key, bytes(raw), hashlib.sha256).digest()[:16]
            raw[48:64] = sig
        sock.sendall(struct.pack(">I", len(raw)) + bytes(raw))

    def _handle_smb_conn(self, sock: socket.socket) -> None:
        sock.settimeout(5.0)
        smb_ntlm = None
        smb_signing_key: bytes | None = None
        server_guid = uuid.uuid4().bytes_le
        session_id = 0x100000000001
        tree_id = 1
        pipe_file_id = b"\x01" * 16
        pipe_open = False
        pipe_out_queue: list[bytes] = []

        # Per-pipe DCE/RPC state
        rpc_ntlm = None
        rpc_header_sign = False
        rpc_rx_buf = bytearray()
        rpc_stub_accum = bytearray()

        def handle_rpc_pdu(pdu: bytes) -> None:
            nonlocal rpc_ntlm, rpc_header_sign
            vers, _, ptype, flags, _, frag_len, auth_len, call_id = struct.unpack_from("<BBBB4sHHI", pdu, 0)
            if ptype == PTYPE_BIND:
                # Parse first context item's abstract syntax UUID.
                abstract_uuid = uuid.UUID(bytes_le=pdu[32:48])
                if abstract_uuid != ICERTPASSAGE_UUID:
                    nak = _build_common_header(PTYPE_BIND_NAK, PFC_FIRST_FRAG | PFC_LAST_FRAG, 18, 0, call_id) + struct.pack("<H", 1)
                    pipe_out_queue.append(nak)
                    return
                rpc_header_sign = bool(flags & PFC_SUPPORT_HEADER_SIGN) and self.support_header_sign
                type2 = b""
                if auth_len > 0:
                    sec_off = frag_len - auth_len - 8
                    type1 = pdu[sec_off + 8 : frag_len]
                    rpc_ntlm = spnego.server(protocol="ntlm")
                    type2 = rpc_ntlm.step(type1) or b""
                # Build BIND_ACK
                sec_addr = b"\\PIPE\\cert\x00"
                body = bytearray()
                body.extend(struct.pack("<HHI", 4280, 4280, 1))
                body.extend(struct.pack("<H", len(sec_addr)))
                body.extend(sec_addr)
                while (16 + len(body)) & 3:
                    body.append(0)
                # p_result_list: 1 accepted context with NDR32
                body.extend(struct.pack("<BBH", 1, 0, 0))
                body.extend(struct.pack("<HH", 0, 0))  # ACCEPTANCE
                body.extend(NDR32_UUID.bytes_le)
                body.extend(struct.pack("<HH", 2, 0))
                auth_sec = b""
                if type2:
                    pad_len = (-len(body)) & 3
                    body.extend(b"\x00" * pad_len)
                    auth_sec = _build_sec_trailer(RPC_C_AUTHN_WINNT, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, pad_len, 1) + type2
                ack_flags = PFC_FIRST_FRAG | PFC_LAST_FRAG | (PFC_SUPPORT_HEADER_SIGN if rpc_header_sign else 0)
                ack_frag_len = 16 + len(body) + len(auth_sec)
                ack = _build_common_header(PTYPE_BIND_ACK, ack_flags, ack_frag_len, len(type2), call_id) + bytes(body) + auth_sec
                pipe_out_queue.append(ack)
                with self._lock:
                    self.rpc_binds += 1
                return

            if ptype == PTYPE_AUTH3:
                if rpc_ntlm is not None and auth_len > 0:
                    type3 = pdu[frag_len - auth_len : frag_len]
                    rpc_ntlm.step(type3)
                    with self._lock:
                        self.last_rpc_principal = getattr(rpc_ntlm, "client_principal", None)
                return

            if ptype == PTYPE_REQUEST:
                if auth_len == 0 or rpc_ntlm is None or not rpc_ntlm.complete:
                    # Enforce PKT_PRIVACY (ESC11 hardening, like real Windows Server AD CS!)
                    fault = _build_common_header(PTYPE_FAULT, PFC_FIRST_FRAG | PFC_LAST_FRAG, 32, 0, call_id) + struct.pack(
                        "<IHBBII", 0, 0, 0, 0, 0x00000005, 0
                    )
                    pipe_out_queue.append(fault)
                    return
                sec_off = frag_len - auth_len - 8
                header = pdu[:24]
                enc_stub = pdu[24:sec_off]
                sec_trailer = pdu[sec_off : sec_off + 8]
                sig = pdu[sec_off + 8 : frag_len]
                _, _, pad_len, _, ctx_id = struct.unpack("<BBBBI", sec_trailer)
                if rpc_header_sign:
                    unw = rpc_ntlm.unwrap_iov(
                        [
                            (BufferType.data_readonly, header),
                            (BufferType.data, enc_stub),
                            (BufferType.data_readonly, sec_trailer),
                            (BufferType.header, sig),
                        ]
                    )
                    plain_padded = unw.buffers[1].data or b""
                else:
                    unw = rpc_ntlm.unwrap_iov(
                        [
                            (BufferType.data, enc_stub),
                            (BufferType.header, sig),
                        ]
                    )
                    plain_padded = unw.buffers[0].data or b""
                plain_chunk = plain_padded[: len(plain_padded) - pad_len] if pad_len else plain_padded
                rpc_stub_accum.extend(plain_chunk)
                if not (flags & PFC_LAST_FRAG):
                    return
                full_req_stub = bytes(rpc_stub_accum)
                rpc_stub_accum.clear()
                resp_stub = self._process_cert_server_request(full_req_stub)

                # Optionally split response across multiple DCE/RPC fragments to test client reassembly!
                chunk_size = self.fragment_response_bytes or 4096
                off = 0
                while True:
                    end = min(len(resp_stub), off + chunk_size)
                    chunk = resp_stub[off:end]
                    rflags = 0
                    if off == 0:
                        rflags |= PFC_FIRST_FRAG
                    if end >= len(resp_stub):
                        rflags |= PFC_LAST_FRAG
                    rpad = (-len(chunk)) & 15
                    padded = chunk + (b"\x00" * rpad)
                    rsec = _build_sec_trailer(RPC_C_AUTHN_WINNT, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, rpad, ctx_id)
                    rfrag_len = 24 + len(padded) + 8 + NTLM_SIG_LENGTH
                    rhdr = _build_common_header(PTYPE_RESPONSE, rflags, rfrag_len, NTLM_SIG_LENGTH, call_id) + struct.pack(
                        "<IHBB", len(resp_stub) - off, 0, 0, 0
                    )
                    if rpc_header_sign:
                        wr = rpc_ntlm.wrap_iov(
                            [
                                (BufferType.data_readonly, rhdr),
                                (BufferType.data, padded),
                                (BufferType.data_readonly, rsec),
                                (BufferType.header, NTLM_SIG_LENGTH),
                            ]
                        )
                        renc = wr.buffers[1].data or b""
                        rsig = wr.buffers[3].data or b""
                    else:
                        wr = rpc_ntlm.wrap_iov(
                            [
                                (BufferType.data, padded),
                                (BufferType.header, NTLM_SIG_LENGTH),
                            ]
                        )
                        renc = wr.buffers[0].data or b""
                        rsig = wr.buffers[1].data or b""
                    pipe_out_queue.append(rhdr + renc + rsec + rsig)
                    off = end
                    if off >= len(resp_stub):
                        break

        try:
            while not self._stop.is_set():
                nb_hdr = self._recv_exact(sock, 4)
                if not nb_hdr:
                    break
                pkt_len = struct.unpack(">I", nb_hdr)[0]
                pkt = self._recv_exact(sock, pkt_len)
                if not pkt:
                    break
                req_hdr = SMB2HeaderRequest()
                req_hdr.unpack(pkt)
                cmd = req_hdr["command"].get_value()
                body = req_hdr["data"].get_value()
                if req_hdr["flags"].has_flag(Smb2Flags.SMB2_FLAGS_SIGNED):
                    with self._lock:
                        self.signed_smb_requests += 1

                if cmd == Commands.SMB2_NEGOTIATE:
                    neg_resp = SMB2NegotiateResponse()
                    neg_resp["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
                    neg_resp["dialect_revision"] = Dialects.SMB_2_1_0
                    neg_resp["server_guid"] = server_guid
                    neg_resp["capabilities"] = Capabilities.SMB2_GLOBAL_CAP_LARGE_MTU
                    neg_resp["max_transact_size"] = 65536
                    neg_resp["max_read_size"] = 65536
                    neg_resp["max_write_size"] = 65536
                    neg_resp["buffer"] = b""
                    self._send_smb_response(sock, req_hdr, neg_resp.pack())

                elif cmd == Commands.SMB2_SESSION_SETUP:
                    ss_req = SMB2SessionSetupRequest()
                    ss_req.unpack(body)
                    in_tok = ss_req["buffer"].get_value()
                    if smb_ntlm is None:
                        smb_ntlm = spnego.server(protocol="ntlm")
                    try:
                        out_tok = smb_ntlm.step(in_tok) or b""
                    except SpnegoError:
                        smb_ntlm = None
                        err_resp = SMB2SessionSetupResponse()
                        self._send_smb_response(
                            sock,
                            req_hdr,
                            err_resp.pack(),
                            status=NtStatus.STATUS_LOGON_FAILURE,
                            session_id=session_id,
                        )
                        continue
                    ss_resp = SMB2SessionSetupResponse()
                    ss_resp["session_flags"] = 0
                    ss_resp["buffer"] = out_tok
                    st = NtStatus.STATUS_SUCCESS if smb_ntlm.complete else NtStatus.STATUS_MORE_PROCESSING_REQUIRED
                    if smb_ntlm.complete and smb_ntlm.session_key:
                        smb_signing_key = smb_ntlm.session_key[:16].ljust(16, b"\x00")
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        ss_resp.pack(),
                        status=st,
                        session_id=session_id,
                        signing_key=smb_signing_key if smb_ntlm.complete else None,
                    )

                elif cmd == Commands.SMB2_TREE_CONNECT:
                    tc_resp = SMB2TreeConnectResponse()
                    tc_resp["share_type"] = ShareType.SMB2_SHARE_TYPE_PIPE
                    tc_resp["share_flags"] = 0
                    tc_resp["capabilities"] = 0
                    tc_resp["maximal_access"] = 0x001F01FF
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        tc_resp.pack(),
                        tree_id=tree_id,
                        signing_key=smb_signing_key,
                    )

                elif cmd == Commands.SMB2_IOCTL:
                    ioctl_req = SMB2IOCTLRequest()
                    ioctl_req.unpack(body)
                    val_resp = SMB2ValidateNegotiateInfoResponse()
                    val_resp["capabilities"] = Capabilities.SMB2_GLOBAL_CAP_LARGE_MTU
                    val_resp["guid"] = server_guid
                    val_resp["security_mode"] = SecurityMode.SMB2_NEGOTIATE_SIGNING_ENABLED
                    val_resp["dialect"] = Dialects.SMB_2_1_0
                    val_bytes = val_resp.pack()
                    ioctl_resp = SMB2IOCTLResponse()
                    ioctl_resp["ctl_code"] = ioctl_req["ctl_code"].get_value()
                    ioctl_resp["file_id"] = ioctl_req["file_id"].get_value()
                    ioctl_resp["output_offset"] = 112
                    ioctl_resp["output_count"] = len(val_bytes)
                    ioctl_resp["buffer"] = val_bytes
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        ioctl_resp.pack(),
                        signing_key=smb_signing_key,
                    )

                elif cmd == Commands.SMB2_CREATE:
                    cr_req = SMB2CreateRequest()
                    cr_req.unpack(body)
                    name = cr_req["buffer_path"].get_value().decode("utf-16-le", errors="ignore").lower()
                    if self.pipe_missing or name != "cert":
                        # Minimal SMB2 error response (structure_size=9)
                        err_payload = struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
                        self._send_smb_response(
                            sock,
                            req_hdr,
                            err_payload,
                            status=NtStatus.STATUS_OBJECT_NAME_NOT_FOUND,
                            signing_key=smb_signing_key,
                        )
                        continue
                    pipe_open = True
                    cr_resp = SMB2CreateResponse()
                    cr_resp["file_id"] = pipe_file_id
                    self._send_smb_response(sock, req_hdr, cr_resp.pack(), signing_key=smb_signing_key)

                elif cmd == Commands.SMB2_WRITE:
                    wr_req = SMB2WriteRequest()
                    wr_req.unpack(body)
                    written = wr_req["buffer"].get_value()
                    rpc_rx_buf.extend(written)
                    while len(rpc_rx_buf) >= 16:
                        flen = struct.unpack_from("<H", rpc_rx_buf, 8)[0]
                        if len(rpc_rx_buf) < flen:
                            break
                        pdu = bytes(rpc_rx_buf[:flen])
                        del rpc_rx_buf[:flen]
                        handle_rpc_pdu(pdu)
                    wr_resp = SMB2WriteResponse()
                    wr_resp["count"] = len(written)
                    self._send_smb_response(sock, req_hdr, wr_resp.pack(), signing_key=smb_signing_key)

                elif cmd == Commands.SMB2_READ:
                    rd_req = SMB2ReadRequest()
                    rd_req.unpack(body)
                    max_len = rd_req["length"].get_value()
                    data = pipe_out_queue.pop(0) if pipe_out_queue else b""
                    st = NtStatus.STATUS_SUCCESS
                    if len(data) > max_len:
                        pipe_out_queue.insert(0, data[max_len:])
                        data = data[:max_len]
                        st = NtStatus.STATUS_BUFFER_OVERFLOW
                    rd_resp = SMB2ReadResponse()
                    rd_resp["buffer"] = data
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        rd_resp.pack(),
                        status=st,
                        signing_key=smb_signing_key,
                    )

                elif cmd == Commands.SMB2_CLOSE:
                    pipe_open = False
                    cl_resp = SMB2CloseResponse()
                    self._send_smb_response(sock, req_hdr, cl_resp.pack(), signing_key=smb_signing_key)

                elif cmd == Commands.SMB2_TREE_DISCONNECT:
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        SMB2TreeDisconnect().pack(),
                        signing_key=smb_signing_key,
                    )

                elif cmd == Commands.SMB2_LOGOFF:
                    self._send_smb_response(
                        sock,
                        req_hdr,
                        SMB2Logoff().pack(),
                        signing_key=smb_signing_key,
                    )
                    break
        except Exception:
            self.last_error = traceback.format_exc()
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _process_cert_server_request(self, stub: bytes) -> bytes:
        _, authority, req_id, attribs_text, csr_der = _decode_ndr_request_stub(stub)
        with self._lock:
            self.rpc_calls += 1
            self.last_authority = authority

        if not authority or authority.lower() != self.ca_name.lower():
            return _encode_ndr_response_stub(
                request_id=req_id,
                disposition=CR_DISP_DENIED,
                cert_chain_blob=b"",
                encoded_cert_blob=b"",
                disposition_message=f"Unknown authority '{authority}'",
                hresult=0x80070057,
            )

        # Retrieve existing pending request (pdwRequestId > 0, empty csr_der)
        if req_id > 0 and not csr_der:
            with self._lock:
                entry = self.requests.get(req_id)
            if entry is None:
                return _encode_ndr_response_stub(
                    request_id=req_id,
                    disposition=CR_DISP_DENIED,
                    cert_chain_blob=b"",
                    encoded_cert_blob=b"",
                    disposition_message="Request ID not found",
                    hresult=0x80094004,
                )
            if entry["status"] == "pending":
                return _encode_ndr_response_stub(
                    request_id=req_id,
                    disposition=CR_DISP_UNDER_SUBMISSION,
                    cert_chain_blob=b"",
                    encoded_cert_blob=b"",
                    disposition_message="Taken Under Submission",
                    hresult=0,
                )
            if entry["status"] == "denied":
                return _encode_ndr_response_stub(
                    request_id=req_id,
                    disposition=CR_DISP_DENIED,
                    cert_chain_blob=b"",
                    encoded_cert_blob=b"",
                    disposition_message=entry.get("message", "Denied"),
                    hresult=entry.get("hresult", 0x80094011),
                )
            leaf: x509.Certificate = entry["cert"]
            return _encode_ndr_response_stub(
                request_id=req_id,
                disposition=CR_DISP_ISSUED,
                cert_chain_blob=self._make_p7b_chain(leaf),
                encoded_cert_blob=leaf.public_bytes(serialization.Encoding.DER),
                disposition_message="Issued",
                hresult=0,
            )

        # New CSR submission
        template: str | None = None
        for line in attribs_text.replace("\r\n", "\n").split("\n"):
            if line.lower().startswith("certificatetemplate:"):
                template = line.split(":", 1)[1].strip() or None
        with self._lock:
            self.last_template = template
            self.last_csr_der = csr_der

        tpl_meta = next((t for t in self.templates if template and t["cn"].lower() == template.lower()), None)
        if template and tpl_meta is None:
            return _encode_ndr_response_stub(
                request_id=0,
                disposition=CR_DISP_DENIED,
                cert_chain_blob=b"",
                encoded_cert_blob=b"",
                disposition_message=f"Template '{template}' is not supported",
                hresult=0x80094800,
            )

        if self.default_disposition == "deny":
            return _encode_ndr_response_stub(
                request_id=0,
                disposition=CR_DISP_DENIED,
                cert_chain_blob=b"",
                encoded_cert_blob=b"",
                disposition_message=self.deny_message,
                hresult=self.deny_hresult,
            )

        requires_approval = (
            self.default_disposition == "pending"
            or (tpl_meta is not None and bool(int(tpl_meta.get("enroll_flag", 0)) & CT_FLAG_PEND_ALL_REQUESTS))
        )
        with self._lock:
            new_id = self.next_req_id
            self.next_req_id += 1
            if requires_approval:
                self.requests[new_id] = {
                    "status": "pending",
                    "csr_der": csr_der,
                    "template": template,
                    "cert": None,
                }
                return _encode_ndr_response_stub(
                    request_id=new_id,
                    disposition=CR_DISP_UNDER_SUBMISSION,
                    cert_chain_blob=b"",
                    encoded_cert_blob=b"",
                    disposition_message="Taken Under Submission",
                    hresult=0,
                )
            leaf = self._sign_der_csr(csr_der, template)
            self.requests[new_id] = {
                "status": "issued",
                "csr_der": csr_der,
                "template": template,
                "cert": leaf,
            }
            return _encode_ndr_response_stub(
                request_id=new_id,
                disposition=CR_DISP_ISSUED,
                cert_chain_blob=self._make_p7b_chain(leaf),
                encoded_cert_blob=leaf.public_bytes(serialization.Encoding.DER),
                disposition_message="Issued",
                hresult=0,
            )


class MockAdcsNativeSuite:
    """Paired real-socket AD LDAP + MS-ICPR SMB/DCE-RPC servers sharing one CA chain & NTLM DB."""

    def __init__(
        self,
        *,
        ldap_mode: str = "sasl",
        domain: str = "LAB",
        ad_domain: str = "corp.example",
        username: str = "enroll-svc",
        password: str = "SyntheticLabPass!99",
        ca_name: str = "corp-DC01-CA",
        ca_dns: str = "ca.corp.example",
        extra_cas: list[dict] | None = None,
        templates: list[dict] | None = None,
        directory_objects: list[dict] | None = None,
        extra_accounts: list[tuple[str, str]] | None = None,
        template_page_size: int | None = None,
        binary_attr_options: bool = False,
        default_disposition: str = "issue",
        deny_hresult: int = 0x80094800,
        legacy_adcs_ca: bool = False,
        require_cbt: bool = True,
        require_signing: bool = True,
        override_subject_cn: str | None = None,
        return_wrong_key: bool = False,
        pipe_missing: bool = False,
        support_header_sign: bool = True,
        fragment_response_bytes: int | None = None,
    ):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="mock-adcs-suite-")
        self._ntlm_user_file = Path(self._tmpdir.name) / "ntlm_users"
        lines = [
            f"{domain}:{username}:{password}",
            f":{username}@{ad_domain}:{password}",
            f":{username}:{password}",
        ]
        for acct_user, acct_pass in extra_accounts or ():
            lines.extend([
                f"{domain}:{acct_user}:{acct_pass}",
                f":{acct_user}@{ad_domain}:{acct_pass}",
                f":{acct_user}:{acct_pass}",
            ])
        self._ntlm_user_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._prev_ntlm_env: str | None = None

        dc_parts = tuple(ad_domain.split("."))
        self.root_key, self.root_cert = make_ad_ca_cert(
            "Lab Root CA",
            dc_parts=dc_parts,
            critical_basic_constraints=not legacy_adcs_ca,
        )
        self.issuing_key, self.issuing_cert = make_ad_ca_cert(
            ca_name,
            dc_parts=dc_parts,
            issuer_key=self.root_key,
            issuer_cert=self.root_cert,
            critical_basic_constraints=not legacy_adcs_ca,
        )
        self.ldap = MockAdLdapServer(
            mode=ldap_mode,
            domain=domain,
            ad_domain=ad_domain,
            username=username,
            password=password,
            ca_name=ca_name,
            ca_dns=ca_dns,
            extra_cas=extra_cas,
            templates=templates,
            directory_objects=directory_objects,
            template_page_size=template_page_size,
            binary_attr_options=binary_attr_options,
            root_key=self.root_key,
            root_cert=self.root_cert,
            issuing_key=self.issuing_key,
            issuing_cert=self.issuing_cert,
            legacy_adcs_ca=legacy_adcs_ca,
            require_cbt=require_cbt,
            require_signing=require_signing,
            ntlm_user_file=self._ntlm_user_file,
        )
        self.rpc = MockAdcsRpcServer(
            domain=domain,
            ad_domain=ad_domain,
            username=username,
            password=password,
            ca_name=ca_name,
            root_key=self.root_key,
            root_cert=self.root_cert,
            issuing_key=self.issuing_key,
            issuing_cert=self.issuing_cert,
            templates=templates,
            default_disposition=default_disposition,
            deny_hresult=deny_hresult,
            override_subject_cn=override_subject_cn,
            return_wrong_key=return_wrong_key,
            pipe_missing=pipe_missing,
            support_header_sign=support_header_sign,
            fragment_response_bytes=fragment_response_bytes,
            ntlm_user_file=self._ntlm_user_file,
        )

    @property
    def ca_chain_pem(self) -> str:
        return self.ldap.ca_chain_pem

    def start(self) -> "MockAdcsNativeSuite":
        self._prev_ntlm_env = os.environ.get("NTLM_USER_FILE")
        os.environ["NTLM_USER_FILE"] = str(self._ntlm_user_file)
        self.ldap.start()
        self.rpc.start()
        return self

    def stop(self) -> None:
        self.rpc.stop()
        self.ldap.stop()
        if self._prev_ntlm_env is None:
            os.environ.pop("NTLM_USER_FILE", None)
        else:
            os.environ["NTLM_USER_FILE"] = self._prev_ntlm_env
        self._tmpdir.cleanup()

    def __enter__(self) -> "MockAdcsNativeSuite":
        return self.start()

    def __exit__(self, *args) -> None:
        self.stop()
