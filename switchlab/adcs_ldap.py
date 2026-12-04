"""Pure-Python Active Directory LDAPv3 client for AD CS discovery.

Supports:
  1. LDAP (389) with SASL GSS-SPNEGO NTLMv2 signing & sealing (RFC 4422 4-byte framing).
  2. LDAPS (636) with TLS + RFC 5929 tls-server-end-point channel bindings.
  3. LDAP (389) + StartTLS (1.3.6.1.4.1.1466.20037) + RFC 5929 channel bindings.

Uses only stdlib sockets/ssl + already-installed pyasn1, pyspnego, and cryptography.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import socket
import ssl
import struct
from typing import Any, Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from pyasn1.codec.ber import encoder as ber_encoder
from pyasn1.type import tag as asn1_tag
from pyasn1.type import univ
import spnego
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import NegotiateOptions, SpnegoError

from .certsrv import (
    DiscoveredTemplate,
    TlsPeerInfo,
    _format_tls_error,
    _inspect_tls_peer,
    _is_tls_exception,
    derive_ad_domain_from_cert_pem,
    derive_ad_domain_from_dn,
    derive_ad_domain_from_hostname,
    derive_ad_domain_from_username,
)
from .csr import certificate_summary, parse_ca_certificate_bundle

LDAP_STARTTLS_OID = "1.3.6.1.4.1.1466.20037"
LDAP_PAGED_RESULTS_OID = "1.2.840.113556.1.4.319"
CLIENT_AUTH_EKU_OID = "1.3.6.1.5.5.7.3.2"
KB5014754_SID_URI_PREFIX = "tag:microsoft.com,2022-09-14:sid:"

# [MS-CRTD] bitmasks
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002

# LDAP result codes (RFC 4511 §4.1.9)
LDAP_SUCCESS = 0
LDAP_SIZE_LIMIT_EXCEEDED = 4
LDAP_SASL_BIND_IN_PROGRESS = 14
LDAP_NO_SUCH_OBJECT = 32
LDAP_INVALID_CREDENTIALS = 49
LDAP_INSUFFICIENT_ACCESS_RIGHTS = 50
LDAP_UNWILLING_TO_PERFORM = 53
LDAP_STRONG_AUTH_REQUIRED = 8

MAX_LDAP_FRAME_BYTES = 16 * 1024 * 1024
MAX_LDAP_ENTRIES = 2000


class AdcsLdapError(Exception):
    """Structured, secret-free error returned from AD LDAP discovery."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "ldap_error",
        result_code: int | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.result_code = result_code


@dataclass(frozen=True)
class AdcsLdapConfig:
    host: str
    port: int
    transport: Literal["sasl", "ldaps", "starttls"]
    username: str
    password: str = field(repr=False)
    tls_verify: Literal["system", "trust_bundle", "insecure", "none"] = "none"
    tls_trust_pem: str | None = field(default=None, repr=False)
    timeout_seconds: float = 15.0


@dataclass(frozen=True)
class DiscoveredEnterpriseCa:
    name: str
    dns_hostname: str | None
    templates: list[str]
    has_ca_certificate: bool


@dataclass(frozen=True)
class AdSubjectLookupResult:
    distinguished_name: str
    object_kind: Literal["user", "computer"]
    cn: str | None = None
    sam_account_name: str | None = None
    user_principal_name: str | None = None
    dns_hostname: str | None = None
    mail: str | None = None
    object_sid: str | None = None


def decode_windows_sid(raw: bytes | bytearray | None) -> str | None:
    """Decode a binary Windows Security Identifier ([MS-DTYP] §2.4.2.2) into 'S-1-5-...' form."""
    if not raw or len(raw) < 8:
        return None
    revision = raw[0]
    sub_auth_count = raw[1]
    if revision != 1 or sub_auth_count > 15:
        return None
    if len(raw) != 8 + 4 * sub_auth_count:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    if sub_auth_count == 0:
        return f"S-{revision}-{authority}"
    subs = struct.unpack_from(f"<{sub_auth_count}I", raw, 8)
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)


def format_kb5014754_sid_uri(sid: str) -> str:
    """Format a Windows SID string as Microsoft's KB5014754 strong-mapping URI SAN."""
    return f"{KB5014754_SID_URI_PREFIX}{sid.strip()}"


@dataclass(frozen=True)
class AdcsLdapDiscovery:
    ad_domain: str | None
    dns_hostname: str | None
    default_naming_context: str | None
    configuration_naming_context: str | None
    discovered_cas: list[DiscoveredEnterpriseCa]
    selected_ca_name: str | None
    selected_ca_dns_hostname: str | None
    templates: list[DiscoveredTemplate]
    ca_certificate_pem: str | None = field(default=None, repr=False)
    ca_certificate_summary: dict[str, Any] | None = None
    tls_peer: TlsPeerInfo | None = None


# ---------------------------------------------------------------------------
# Minimal RFC 4511 ASN.1 BER codec using pyasn1 (encoding) + TLV parser (decoding)
# ---------------------------------------------------------------------------


def _ctx_octets(tag_num: int, value: bytes) -> univ.OctetString:
    return univ.OctetString(value).subtype(
        implicitTag=asn1_tag.Tag(asn1_tag.tagClassContext, asn1_tag.tagFormatSimple, tag_num)
    )


def _ber_wrap(tag_byte: int, payload: bytes) -> bytes:
    n = len(payload)
    if n < 0x80:
        len_bytes = bytes([n])
    else:
        num = (n.bit_length() + 7) // 8
        len_bytes = bytes([0x80 | num]) + n.to_bytes(num, "big")
    return bytes([tag_byte]) + len_bytes + payload


def _encode_ldap_message(message_id: int, protocol_op_ber: bytes, controls_ber: bytes | None = None) -> bytes:
    body = ber_encoder.encode(univ.Integer(message_id)) + protocol_op_ber
    if controls_ber:
        body += _ber_wrap(0xA0, controls_ber)
    return _ber_wrap(0x30, body)


def encode_sasl_bind_request(message_id: int, mechanism: str, credentials: bytes | None) -> bytes:
    """Encode RFC 4511 BindRequest with SASL authentication."""
    sasl_body = ber_encoder.encode(univ.OctetString(mechanism.encode("ascii")))
    if credentials is not None:
        sasl_body += ber_encoder.encode(univ.OctetString(credentials))
    sasl_creds = _ber_wrap(0xA3, sasl_body)  # [CONTEXT 3] CONSTRUCTED
    bind_body = (
        ber_encoder.encode(univ.Integer(3))  # LDAPv3
        + ber_encoder.encode(univ.OctetString(b""))  # name (empty for SASL)
        + sasl_creds
    )
    return _encode_ldap_message(message_id, _ber_wrap(0x60, bind_body))  # [APPLICATION 0]


def encode_extended_request(message_id: int, oid: str, value: bytes | None = None) -> bytes:
    """Encode RFC 4511 ExtendedRequest (e.g. StartTLS)."""
    ext_body = ber_encoder.encode(_ctx_octets(0, oid.encode("ascii")))
    if value is not None:
        ext_body += ber_encoder.encode(_ctx_octets(1, value))
    return _encode_ldap_message(message_id, _ber_wrap(0x77, ext_body))  # [APPLICATION 23]


def encode_unbind_request(message_id: int) -> bytes:
    """Encode RFC 4511 UnbindRequest."""
    return _encode_ldap_message(message_id, _ber_wrap(0x42, b""))  # [APPLICATION 2] NULL


def escape_ldap_filter_value(value: str) -> str:
    """Escape a string for RFC 4515 LDAP search filter assertion values."""
    out: list[str] = []
    for ch in value:
        if ch == "\\":
            out.append("\\5c")
        elif ch == "*":
            out.append("\\2a")
        elif ch == "(":
            out.append("\\28")
        elif ch == ")":
            out.append("\\29")
        elif ch == "\x00":
            out.append("\\00")
        else:
            out.append(ch)
    return "".join(out)


def encode_filter_present(attr: str) -> bytes:
    """Encode RFC 4511 Filter::present [7] IMPLICIT AttributeDescription."""
    return ber_encoder.encode(_ctx_octets(7, attr.encode("ascii")))


def encode_filter_equality(attr: str, value: str) -> bytes:
    """Encode RFC 4511 Filter::equalityMatch [3] IMPLICIT AttributeValueAssertion.

    Because RFC 4511 BER transmits the assertion value directly as an OCTET STRING,
    special filter characters (*, (, ), \\, NUL) are matched literally without string injection.
    """
    inner = ber_encoder.encode(univ.OctetString(attr.encode("ascii"))) + ber_encoder.encode(
        univ.OctetString(value.encode("utf-8"))
    )
    return _ber_wrap(0xA3, inner)


def encode_filter_and(filters: list[bytes]) -> bytes:
    """Encode RFC 4511 Filter::and [0] IMPLICIT SET OF Filter."""
    if not filters:
        raise ValueError("AND filter requires at least one subfilter")
    return _ber_wrap(0xA0, b"".join(filters))


def encode_filter_or(filters: list[bytes]) -> bytes:
    """Encode RFC 4511 Filter::or [1] IMPLICIT SET OF Filter."""
    if not filters:
        raise ValueError("OR filter requires at least one subfilter")
    return _ber_wrap(0xA1, b"".join(filters))


def encode_filter_not(inner: bytes) -> bytes:
    """Encode RFC 4511 Filter::not [2] Filter (explicit tag wrapping a CHOICE)."""
    return _ber_wrap(0xA2, inner)


def encode_paged_results_control(page_size: int, cookie: bytes = b"") -> bytes:
    """Encode RFC 2696 Simple Paged Results Control."""
    ctrl_val = _ber_wrap(
        0x30,
        ber_encoder.encode(univ.Integer(page_size)) + ber_encoder.encode(univ.OctetString(cookie)),
    )
    ctrl_body = (
        ber_encoder.encode(univ.OctetString(LDAP_PAGED_RESULTS_OID.encode("ascii")))
        + ber_encoder.encode(univ.Boolean(False))
        + ber_encoder.encode(univ.OctetString(ctrl_val))
    )
    return _ber_wrap(0x30, ctrl_body)


def encode_search_request(
    message_id: int,
    *,
    base_dn: str,
    scope: int,
    filter_ber: bytes,
    attributes: list[str],
    time_limit: int = 15,
    size_limit: int = 0,
    controls_ber: bytes | None = None,
) -> bytes:
    """Encode RFC 4511 SearchRequest ([APPLICATION 3])."""
    attrs_inner = b"".join(ber_encoder.encode(univ.OctetString(a.encode("ascii"))) for a in attributes)
    search_body = (
        ber_encoder.encode(univ.OctetString(base_dn.encode("utf-8")))
        + ber_encoder.encode(univ.Enumerated(scope))
        + ber_encoder.encode(univ.Enumerated(0))  # derefAliases = neverDerefAliases
        + ber_encoder.encode(univ.Integer(size_limit))
        + ber_encoder.encode(univ.Integer(time_limit))
        + ber_encoder.encode(univ.Boolean(False))  # typesOnly = False
        + filter_ber
        + _ber_wrap(0x30, attrs_inner)
    )
    return _encode_ldap_message(message_id, _ber_wrap(0x63, search_body), controls_ber=controls_ber)


@dataclass(frozen=True)
class BerElement:
    tag_class: int  # 0=universal, 1=application, 2=context, 3=private
    constructed: bool
    tag_num: int
    value: bytes


def _parse_ber_tlv(data: bytes, offset: int = 0) -> tuple[BerElement, int]:
    """Parse one BER TLV element from data starting at offset. Returns (element, next_offset)."""
    if offset >= len(data):
        raise ValueError("Truncated BER tag")
    first = data[offset]
    offset += 1
    tag_class = (first >> 6) & 0x03
    constructed = bool(first & 0x20)
    tag_num = first & 0x1F
    if tag_num == 0x1F:
        tag_num = 0
        while True:
            if offset >= len(data):
                raise ValueError("Truncated BER high-tag number")
            b = data[offset]
            offset += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
    if offset >= len(data):
        raise ValueError("Truncated BER length")
    len_byte = data[offset]
    offset += 1
    if len_byte == 0x80:
        # Indefinite length (constructed only): scan child TLVs until 0x00 0x00 EOC.
        if not constructed:
            raise ValueError("Indefinite length on primitive BER element")
        start_val = offset
        while True:
            if offset + 2 <= len(data) and data[offset] == 0x00 and data[offset + 1] == 0x00:
                val = data[start_val:offset]
                return BerElement(tag_class, constructed, tag_num, val), offset + 2
            _, offset = _parse_ber_tlv(data, offset)
    elif len_byte < 0x80:
        length = len_byte
    else:
        num_octets = len_byte & 0x7F
        if num_octets == 0 or num_octets > 4 or offset + num_octets > len(data):
            raise ValueError("Invalid BER length octets")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise ValueError("Truncated BER value")
    return BerElement(tag_class, constructed, tag_num, data[offset : offset + length]), offset + length


def _parse_ber_children(payload: bytes) -> list[BerElement]:
    children: list[BerElement] = []
    pos = 0
    while pos < len(payload):
        elem, pos = _parse_ber_tlv(payload, pos)
        children.append(elem)
    return children


def _ber_int(value: bytes) -> int:
    if not value:
        return 0
    return int.from_bytes(value, "big", signed=True)


def _decode_ldap_message(raw: bytes) -> tuple[int, BerElement, list[BerElement]]:
    """Return (message_id, protocol_op_element, control_elements)."""
    root, _ = _parse_ber_tlv(raw, 0)
    if root.tag_class != 0 or not root.constructed or root.tag_num != 16:
        raise AdcsLdapError("LDAP server returned an invalid ASN.1 message envelope.", code="protocol_error")
    items = _parse_ber_children(root.value)
    if len(items) < 2:
        raise AdcsLdapError("LDAP server returned a truncated LDAPMessage.", code="protocol_error")
    msg_id = _ber_int(items[0].value)
    op = items[1]
    controls: list[BerElement] = []
    if len(items) >= 3 and items[2].tag_class == 2 and items[2].tag_num == 0:
        controls = _parse_ber_children(items[2].value)
    return msg_id, op, controls


def _parse_ldap_result(op: BerElement) -> tuple[int, str, str, dict[int, bytes]]:
    """Parse LDAPResult (resultCode, matchedDN, diagnosticMessage, context_fields)."""
    children = _parse_ber_children(op.value)
    if len(children) < 3:
        raise AdcsLdapError("LDAP server returned a malformed LDAPResult.", code="protocol_error")
    result_code = _ber_int(children[0].value)
    matched_dn = children[1].value.decode("utf-8", errors="replace")
    diag = children[2].value.decode("utf-8", errors="replace").strip()
    extras: dict[int, bytes] = {}
    for item in children[3:]:
        if item.tag_class == 2:
            extras[item.tag_num] = item.value
    return result_code, matched_dn, diag, extras


def _parse_search_entry(op: BerElement) -> tuple[str, dict[str, list[bytes]]]:
    """Parse SearchResultEntry ([APPLICATION 4]) into (dn, {lower_attr: [raw_values]})."""
    children = _parse_ber_children(op.value)
    if len(children) < 2:
        raise AdcsLdapError("LDAP server returned a malformed SearchResultEntry.", code="protocol_error")
    dn = children[0].value.decode("utf-8", errors="replace")
    attrs: dict[str, list[bytes]] = {}
    for attr_seq in _parse_ber_children(children[1].value):
        parts = _parse_ber_children(attr_seq.value)
        if len(parts) < 2:
            continue
        raw_name = parts[0].value.decode("utf-8", errors="replace").lower()
        # Strip LDAP attribute options (e.g. ";binary", ";range=0-1499") so callers
        # always find values under the canonical lowercase attribute name.
        name = raw_name.split(";", 1)[0]
        vals = [v.value for v in _parse_ber_children(parts[1].value)]
        attrs.setdefault(name, []).extend(vals)
    return dn, attrs


def _extract_paged_cookie(controls: list[BerElement]) -> bytes:
    for ctrl in controls:
        parts = _parse_ber_children(ctrl.value)
        if not parts:
            continue
        oid = parts[0].value.decode("ascii", errors="ignore")
        if oid != LDAP_PAGED_RESULTS_OID:
            continue
        # Control value is the last OCTET STRING element.
        val_elem = parts[-1]
        if len(parts) >= 2 and val_elem.tag_class == 0 and val_elem.tag_num == 4 and val_elem.value:
            inner_seq, _ = _parse_ber_tlv(val_elem.value, 0)
            inner_parts = _parse_ber_children(inner_seq.value)
            if len(inner_parts) >= 2:
                return inner_parts[1].value
    return b""


# ---------------------------------------------------------------------------
# Socket + TLS + SASL framing transport
# ---------------------------------------------------------------------------


def _build_ldap_ssl_context(config: AdcsLdapConfig) -> ssl.SSLContext:
    if config.tls_verify == "system":
        return ssl.create_default_context()
    if config.tls_verify == "trust_bundle":
        if not config.tls_trust_pem or not config.tls_trust_pem.strip():
            raise AdcsLdapError("Configured trusted CA certificate is missing or empty.", code="tls_error")
        try:
            ctx = ssl.create_default_context(cadata=config.tls_trust_pem)
        except ssl.SSLError as exc:
            raise AdcsLdapError(
                f"Configured trusted CA certificate could not be loaded: {exc}",
                code="tls_error",
            ) from None
        # Python 3.13 enables VERIFY_X509_STRICT by default, which rejects valid
        # Windows Server AD CS root CAs (e.g. missing AKI or non-critical BasicConstraints).
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        return ctx
    if config.tls_verify == "insecure":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    raise AdcsLdapError("LDAPS and StartTLS require a TLS verification mode.", code="tls_error")


def _extract_ssl_peer_chain(sock: ssl.SSLSocket) -> list[bytes]:
    chain: list[bytes] = []
    get_unverified = getattr(sock, "get_unverified_chain", None)
    if callable(get_unverified):
        try:
            for item in get_unverified() or ():
                if isinstance(item, (bytes, bytearray)) and item:
                    chain.append(bytes(item))
        except Exception:
            pass
    if not chain:
        try:
            der = sock.getpeercert(binary_form=True)
        except Exception:
            der = None
        if der:
            chain.append(bytes(der))
    return chain


def _channel_bindings_from_der(der_cert: bytes) -> GssChannelBindings:
    cert = x509.load_der_x509_certificate(der_cert)
    sig_alg = cert.signature_hash_algorithm
    if sig_alg is None or sig_alg.name.lower() in ("md5", "sha1"):
        digest_alg: hashes.HashAlgorithm = hashes.SHA256()
    else:
        digest_alg = sig_alg
    digest = hashes.Hash(digest_alg)
    digest.update(der_cert)
    return GssChannelBindings(application_data=b"tls-server-end-point:" + digest.finalize())


class _LdapClient:
    """Synchronous bounded LDAPv3 client (intended for asyncio.to_thread)."""

    def __init__(self, config: AdcsLdapConfig):
        self._config = config
        self._sock: socket.socket | ssl.SSLSocket | None = None
        self._msg_id = 0
        self._spnego_ctx: Any = None
        self._sealed = False
        self._plain_buf = bytearray()
        self.peer_chain_der: list[bytes] = []

    def _next_id(self) -> int:
        self._msg_id += 1
        return self._msg_id

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        out = bytearray()
        while len(out) < n:
            chunk = self._sock.recv(n - len(out))
            if not chunk:
                raise AdcsLdapError("LDAP server closed the connection unexpectedly.", code="connection_error")
            out.extend(chunk)
        return bytes(out)

    def _send_raw(self, payload: bytes) -> None:
        assert self._sock is not None
        if self._sealed:
            assert self._spnego_ctx is not None
            wrapped = self._spnego_ctx.wrap(payload).data
            self._sock.sendall(struct.pack(">I", len(wrapped)) + wrapped)
        else:
            self._sock.sendall(payload)

    def _read_next_ber_from_plain_buf(self) -> bytes | None:
        buf = self._plain_buf
        if len(buf) < 2:
            return None
        # Skip multi-byte tag if present (LDAPMessage is always 0x30)
        idx = 1
        if (buf[0] & 0x1F) == 0x1F:
            while idx < len(buf) and (buf[idx] & 0x80):
                idx += 1
            idx += 1
        if idx >= len(buf):
            return None
        len_byte = buf[idx]
        idx += 1
        if len_byte == 0x80:
            # Indefinite length: try parsing complete TLV.
            try:
                _, end_off = _parse_ber_tlv(bytes(buf), 0)
            except ValueError:
                return None
            msg = bytes(buf[:end_off])
            del buf[:end_off]
            return msg
        if len_byte < 0x80:
            length = len_byte
        else:
            num_octets = len_byte & 0x7F
            if num_octets == 0 or num_octets > 4:
                raise AdcsLdapError("LDAP server sent an invalid BER length header.", code="protocol_error")
            if idx + num_octets > len(buf):
                return None
            length = int.from_bytes(buf[idx : idx + num_octets], "big")
            idx += num_octets
        total = idx + length
        if total > MAX_LDAP_FRAME_BYTES:
            raise AdcsLdapError("LDAP server response exceeded safety size limit.", code="protocol_error")
        if len(buf) < total:
            return None
        msg = bytes(buf[:total])
        del buf[:total]
        return msg

    def _recv_message(self) -> tuple[int, BerElement, list[BerElement]]:
        if self._sealed:
            assert self._spnego_ctx is not None
            while True:
                ready = self._read_next_ber_from_plain_buf()
                if ready is not None:
                    return _decode_ldap_message(ready)
                hdr = self._recv_exact(4)
                frame_len = struct.unpack(">I", hdr)[0]
                if frame_len == 0 or frame_len > MAX_LDAP_FRAME_BYTES:
                    raise AdcsLdapError("LDAP server returned an invalid SASL frame length.", code="protocol_error")
                wrapped = self._recv_exact(frame_len)
                try:
                    unwrapped = self._spnego_ctx.unwrap(wrapped).data
                except SpnegoError as exc:
                    raise AdcsLdapError(f"LDAP SASL unwrap/signature verification failed: {exc}", code="auth_failed") from None
                self._plain_buf.extend(unwrapped)
        else:
            # Read exact BER LDAPMessage from stream
            while True:
                ready = self._read_next_ber_from_plain_buf()
                if ready is not None:
                    return _decode_ldap_message(ready)
                assert self._sock is not None
                chunk = self._sock.recv(65536)
                if not chunk:
                    raise AdcsLdapError("LDAP server closed the connection unexpectedly.", code="connection_error")
                self._plain_buf.extend(chunk)

    def connect_and_bind(self) -> None:
        cfg = self._config
        try:
            raw_sock = socket.create_connection((cfg.host, cfg.port), timeout=cfg.timeout_seconds)
            raw_sock.settimeout(cfg.timeout_seconds)
        except socket.timeout:
            raise AdcsLdapError(
                f"Timed out connecting to AD LDAP at {cfg.host}:{cfg.port} after {cfg.timeout_seconds:g}s.",
                code="timeout",
            ) from None
        except OSError as exc:
            raise AdcsLdapError(
                f"Could not connect to AD LDAP at {cfg.host}:{cfg.port}: {exc.strerror or exc}",
                code="connection_error",
            ) from None

        self._sock = raw_sock
        cbt: GssChannelBindings | None = None

        if cfg.transport == "ldaps":
            ssl_ctx = _build_ldap_ssl_context(cfg)
            try:
                tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=cfg.host)
                tls_sock.settimeout(cfg.timeout_seconds)
            except Exception as exc:
                self.close()
                if _is_tls_exception(exc):
                    raise AdcsLdapError(_format_tls_error(exc), code="tls_error") from None
                raise AdcsLdapError(f"LDAPS TLS handshake failed: {exc}", code="tls_error") from None
            self._sock = tls_sock
            self.peer_chain_der = _extract_ssl_peer_chain(tls_sock)
            if self.peer_chain_der:
                cbt = _channel_bindings_from_der(self.peer_chain_der[0])
        elif cfg.transport == "starttls":
            mid = self._next_id()
            self._send_raw(encode_extended_request(mid, LDAP_STARTTLS_OID))
            _, op, _ = self._recv_message()
            if op.tag_class != 1 or op.tag_num != 24:
                raise AdcsLdapError("LDAP server returned an unexpected response to StartTLS.", code="tls_error")
            rc, _, diag, _ = _parse_ldap_result(op)
            if rc != LDAP_SUCCESS:
                raise AdcsLdapError(
                    f"LDAP StartTLS failed (resultCode {rc}{f': {diag}' if diag else ''}). "
                    "Verify the domain controller has a valid server certificate or switch to LDAP (389) SASL sign & seal.",
                    code="tls_error",
                    result_code=rc,
                )
            ssl_ctx = _build_ldap_ssl_context(cfg)
            try:
                tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=cfg.host)
                tls_sock.settimeout(cfg.timeout_seconds)
            except Exception as exc:
                self.close()
                if _is_tls_exception(exc):
                    raise AdcsLdapError(_format_tls_error(exc), code="tls_error") from None
                raise AdcsLdapError(f"LDAP StartTLS handshake failed: {exc}", code="tls_error") from None
            self._sock = tls_sock
            self.peer_chain_der = _extract_ssl_peer_chain(tls_sock)
            if self.peer_chain_der:
                cbt = _channel_bindings_from_der(self.peer_chain_der[0])

        # Perform SASL GSS-SPNEGO NTLMv2 bind.
        # Over plain LDAP 389: negotiate integrity + confidentiality (SASL signing & sealing).
        # Over LDAPS / StartTLS: disable SASL security layer (AD forbids sealing inside TLS) and pass RFC 5929 CBT.
        use_sasl_layer = cfg.transport == "sasl"
        context_req = (
            spnego.ContextReq.integrity
            | spnego.ContextReq.confidentiality
            | spnego.ContextReq.sequence_detect
            | spnego.ContextReq.replay_detect
            if use_sasl_layer
            else spnego.ContextReq.no_integrity
        )
        try:
            ctx = spnego.client(
                username=cfg.username,
                password=cfg.password,
                hostname=cfg.host,
                service="ldap",
                protocol="negotiate",
                options=NegotiateOptions.use_ntlm,
                context_req=context_req,
                channel_bindings=cbt,
            )
            self._spnego_ctx = ctx
            token = ctx.step()
        except SpnegoError as exc:
            raise AdcsLdapError(f"LDAP NTLM/SPNEGO authentication initialization failed: {exc}", code="auth_failed") from None

        while True:
            mid = self._next_id()
            self._send_raw(encode_sasl_bind_request(mid, "GSS-SPNEGO", token))
            _, op, _ = self._recv_message()
            if op.tag_class != 1 or op.tag_num != 1:
                raise AdcsLdapError("LDAP server returned an unexpected response during SASL bind.", code="protocol_error")
            rc, _, diag, extras = _parse_ldap_result(op)
            server_creds = extras.get(7)
            if rc == LDAP_SASL_BIND_IN_PROGRESS:
                if not server_creds:
                    raise AdcsLdapError("LDAP server did not return a SASL challenge token.", code="auth_failed")
                try:
                    token = ctx.step(server_creds)
                except SpnegoError as exc:
                    raise AdcsLdapError(f"LDAP NTLM/SPNEGO challenge processing failed: {exc}", code="auth_failed") from None
                continue
            if rc == LDAP_SUCCESS:
                if server_creds and not ctx.complete:
                    try:
                        ctx.step(server_creds)
                    except SpnegoError:
                        pass
                if use_sasl_layer:
                    self._sealed = True
                return
            if rc == LDAP_INVALID_CREDENTIALS:
                raise AdcsLdapError(
                    "AD LDAP authentication failed (invalid credentials). "
                    "Check username (e.g. LAB\\enroll-svc or enroll@corp.example) and password.",
                    code="auth_failed",
                    result_code=rc,
                )
            if rc == LDAP_STRONG_AUTH_REQUIRED:
                raise AdcsLdapError(
                    "AD LDAP requires signing or TLS (strongAuthRequired). "
                    "Use LDAP (389) SASL sign & seal or LDAPS (636).",
                    code="auth_failed",
                    result_code=rc,
                )
            if rc == LDAP_UNWILLING_TO_PERFORM:
                raise AdcsLdapError(
                    f"AD LDAP refused the bind (unwillingToPerform{f': {diag}' if diag else ''}). "
                    "Check TLS channel binding or LDAP transport settings.",
                    code="auth_failed",
                    result_code=rc,
                )
            raise AdcsLdapError(
                f"AD LDAP bind failed (resultCode {rc}{f': {diag}' if diag else ''}).",
                code="auth_failed",
                result_code=rc,
            )

    def search(
        self,
        *,
        base_dn: str,
        scope: int,
        filter_ber: bytes,
        attributes: list[str],
        paged: bool = False,
        size_limit: int = 0,
        allow_not_found: bool = False,
    ) -> list[tuple[str, dict[str, list[bytes]]]]:
        results: list[tuple[str, dict[str, list[bytes]]]] = []
        cookie = b""
        while True:
            mid = self._next_id()
            ctrl = encode_paged_results_control(500, cookie) if paged else None
            self._send_raw(
                encode_search_request(
                    mid,
                    base_dn=base_dn,
                    scope=scope,
                    filter_ber=filter_ber,
                    attributes=attributes,
                    time_limit=max(3, int(self._config.timeout_seconds)),
                    size_limit=size_limit,
                    controls_ber=ctrl,
                )
            )
            while True:
                _, op, controls = self._recv_message()
                if op.tag_class == 1 and op.tag_num == 4:  # SearchResultEntry
                    if len(results) < MAX_LDAP_ENTRIES:
                        results.append(_parse_search_entry(op))
                elif op.tag_class == 1 and op.tag_num == 19:  # SearchResultReference
                    continue
                elif op.tag_class == 1 and op.tag_num == 5:  # SearchResultDone
                    rc, _, diag, _ = _parse_ldap_result(op)
                    if rc == LDAP_NO_SUCH_OBJECT and allow_not_found:
                        return results
                    if rc == LDAP_SIZE_LIMIT_EXCEEDED and size_limit > 0:
                        return results
                    if rc == LDAP_INSUFFICIENT_ACCESS_RIGHTS:
                        raise AdcsLdapError(
                            f"Insufficient AD LDAP permissions to read {base_dn or 'RootDSE'}.",
                            code="forbidden",
                            result_code=rc,
                        )
                    if rc != LDAP_SUCCESS:
                        raise AdcsLdapError(
                            f"AD LDAP search failed on '{base_dn or 'RootDSE'}' (resultCode {rc}{f': {diag}' if diag else ''}).",
                            code="ldap_error",
                            result_code=rc,
                        )
                    cookie = _extract_paged_cookie(controls) if paged else b""
                    break
                else:
                    raise AdcsLdapError("LDAP server returned an unexpected response during search.", code="protocol_error")
            if not paged or not cookie or len(results) >= MAX_LDAP_ENTRIES:
                return results

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            if not self._sealed:
                sock.sendall(encode_unbind_request(self._next_id()))
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# High-level AD CS discovery over LDAP
# ---------------------------------------------------------------------------


def _first_str(attrs: dict[str, list[bytes]], name: str) -> str | None:
    vals = attrs.get(name.lower())
    if not vals:
        return None
    text = vals[0].decode("utf-8", errors="replace").strip(" \t\r\n\x00")
    return text or None


def _all_strs(attrs: dict[str, list[bytes]], name: str) -> list[str]:
    out: list[str] = []
    for raw in attrs.get(name.lower(), ()):
        text = raw.decode("utf-8", errors="replace").strip(" \t\r\n\x00")
        if text:
            out.append(text)
    return out


def _parse_int32_flags(raw: str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw) & 0xFFFFFFFF
    except ValueError:
        return None


def _assemble_ca_chain(
    ca_der_certs: list[bytes],
    authority_pool_der: list[bytes],
) -> tuple[str | None, dict[str, Any] | None]:
    """Build an issuing-CA -> root-CA PEM chain from AD cACertificate DER blobs."""
    if not ca_der_certs:
        return None, None

    def _load(der: bytes) -> x509.Certificate | None:
        try:
            return x509.load_der_x509_certificate(der)
        except Exception:
            return None

    issuing_candidates = [c for c in (_load(b) for b in ca_der_certs) if c is not None]
    if not issuing_candidates:
        return None, None
    # Pick the newest issuing CA certificate (handles renewed AD CS CAs cleanly).
    issuing_candidates.sort(key=lambda c: c.not_valid_after_utc, reverse=True)
    issuing = issuing_candidates[0]

    pool: list[x509.Certificate] = [c for c in (_load(b) for b in authority_pool_der) if c is not None]
    for extra in issuing_candidates[1:]:
        pool.append(extra)

    chain: list[x509.Certificate] = [issuing]
    seen_fps = {issuing.fingerprint(hashes.SHA256())}
    cur = issuing
    while cur.subject != cur.issuer:
        parent: x509.Certificate | None = None
        for cand in pool:
            fp = cand.fingerprint(hashes.SHA256())
            if fp in seen_fps or cand.subject != cur.issuer:
                continue
            try:
                cur.verify_directly_issued_by(cand)
                parent = cand
                break
            except Exception:
                if parent is None:
                    parent = cand
        if parent is None:
            break
        chain.append(parent)
        seen_fps.add(parent.fingerprint(hashes.SHA256()))
        cur = parent

    pem_blob = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in chain)
    try:
        ca_pem, ordered = parse_ca_certificate_bundle(pem_blob.encode("utf-8"))
        return ca_pem, certificate_summary(ordered[0], len(ordered))
    except ValueError:
        return None, None


def _select_enrollment_service(
    entries: list[tuple[str, dict[str, list[bytes]]]],
    *,
    requested_ca_name: str | None,
    target_rpc_host: str | None,
) -> tuple[dict[str, list[bytes]] | None, list[DiscoveredEnterpriseCa]]:
    discovered: list[DiscoveredEnterpriseCa] = []
    indexed: list[tuple[DiscoveredEnterpriseCa, dict[str, list[bytes]]]] = []
    for _, attrs in entries:
        cn = _first_str(attrs, "cn")
        if not cn:
            continue
        dns_host = _first_str(attrs, "dNSHostName")
        tpls = _all_strs(attrs, "certificateTemplates")
        has_cert = bool(attrs.get("cacertificate"))
        item = DiscoveredEnterpriseCa(
            name=cn,
            dns_hostname=dns_host,
            templates=tpls,
            has_ca_certificate=has_cert,
        )
        discovered.append(item)
        indexed.append((item, attrs))

    if not indexed:
        return None, discovered

    if requested_ca_name:
        needle = requested_ca_name.strip()
        if "\\" in needle:
            needle = needle.split("\\", 1)[1].strip()
        for item, attrs in indexed:
            if item.name.lower() == needle.lower():
                return attrs, discovered
        names = ", ".join(item.name for item in discovered)
        raise AdcsLdapError(
            f"Certificate authority '{requested_ca_name}' was not found in Active Directory Enrollment Services "
            f"(discovered: {names}).",
            code="ca_not_found",
        )

    if target_rpc_host:
        target = target_rpc_host.strip().strip("[]").rstrip(".").lower()
        target_short = target.split(".", 1)[0]
        is_ip = False
        try:
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            pass
        if not is_ip:
            for item, attrs in indexed:
                if item.dns_hostname and item.dns_hostname.rstrip(".").lower() == target:
                    return attrs, discovered
            for item, attrs in indexed:
                if item.dns_hostname and item.dns_hostname.split(".", 1)[0].lower() == target_short:
                    return attrs, discovered

    if len(indexed) == 1:
        return indexed[0][1], discovered

    # Multiple Enterprise CAs and target host did not match dNSHostName (e.g. IP address):
    # prefer an issuing CA with published templates (and a CA cert) over stale/empty entries.
    for item, attrs in indexed:
        if item.templates and item.has_ca_certificate:
            return attrs, discovered
    for item, attrs in indexed:
        if item.templates:
            return attrs, discovered
    return indexed[0][1], discovered


def discover_adcs_via_ldap_sync(
    config: AdcsLdapConfig,
    *,
    requested_ca_name: str | None = None,
    target_rpc_host: str | None = None,
) -> AdcsLdapDiscovery:
    """Connect to AD LDAP and discover AD domain, Enterprise CAs, CA chain, and V1-V4 templates."""
    client = _LdapClient(config)
    try:
        client.connect_and_bind()

        # 1. RootDSE
        root_entries = client.search(
            base_dn="",
            scope=0,  # baseObject
            filter_ber=encode_filter_present("objectClass"),
            attributes=["configurationNamingContext", "defaultNamingContext", "dnsHostName"],
        )
        root_attrs = root_entries[0][1] if root_entries else {}
        config_dn = _first_str(root_attrs, "configurationNamingContext")
        default_dn = _first_str(root_attrs, "defaultNamingContext")
        dc_dns = _first_str(root_attrs, "dnsHostName")

        ad_domain = (
            derive_ad_domain_from_dn(default_dn)
            or derive_ad_domain_from_hostname(dc_dns)
            or derive_ad_domain_from_hostname(config.host)
            or derive_ad_domain_from_username(config.username)
        )

        if not config_dn:
            raise AdcsLdapError(
                "Connected to LDAP, but RootDSE did not return configurationNamingContext (is this an Active Directory DC?).",
                code="protocol_error",
            )

        pki_dn = f"CN=Public Key Services,CN=Services,{config_dn}"

        # 2. Enrollment Services (Enterprise CAs)
        es_dn = f"CN=Enrollment Services,{pki_dn}"
        es_entries = client.search(
            base_dn=es_dn,
            scope=2,  # wholeSubtree
            filter_ber=encode_filter_equality("objectClass", "pKIEnrollmentService"),
            attributes=["cn", "dNSHostName", "cACertificate", "certificateTemplates"],
            allow_not_found=True,
        )
        selected_attrs, discovered_cas = _select_enrollment_service(
            es_entries,
            requested_ca_name=requested_ca_name,
            target_rpc_host=target_rpc_host,
        )

        selected_ca_name = _first_str(selected_attrs, "cn") if selected_attrs else None
        selected_ca_dns = _first_str(selected_attrs, "dNSHostName") if selected_attrs else None
        published_names = _all_strs(selected_attrs, "certificateTemplates") if selected_attrs else []
        published_lookup = {name.lower() for name in published_names}

        # 3. Certification Authorities (+ AIA for intermediate chains)
        ca_pool_der: list[bytes] = []
        for container in (f"CN=Certification Authorities,{pki_dn}", f"CN=AIA,{pki_dn}"):
            ca_entries = client.search(
                base_dn=container,
                scope=2,
                filter_ber=encode_filter_present("cACertificate"),
                attributes=["cn", "cACertificate"],
                allow_not_found=True,
            )
            for _, attrs in ca_entries:
                ca_pool_der.extend(attrs.get("cacertificate", ()))

        ca_pem: str | None = None
        ca_summary: dict[str, Any] | None = None
        if selected_attrs is not None:
            ca_pem, ca_summary = _assemble_ca_chain(selected_attrs.get("cacertificate", []), ca_pool_der)
        if not ad_domain and ca_pem:
            ad_domain = derive_ad_domain_from_cert_pem(ca_pem)

        # 4. Certificate Templates (ALL V1, V2, V3, V4 published on the matched CA)
        tpl_dn = f"CN=Certificate Templates,{pki_dn}"
        tpl_entries = client.search(
            base_dn=tpl_dn,
            scope=2,
            filter_ber=encode_filter_equality("objectClass", "pKICertificateTemplate"),
            attributes=[
                "cn",
                "displayName",
                "msPKI-Template-Schema-Version",
                "msPKI-Certificate-Name-Flag",
                "msPKI-Enrollment-Flag",
                "pKIExtendedKeyUsage",
                "msPKI-Certificate-Application-Policy",
            ],
            paged=True,
            allow_not_found=True,
        )

        templates: list[DiscoveredTemplate] = []
        seen_tpls: set[str] = set()
        for _, attrs in tpl_entries:
            cn = _first_str(attrs, "cn")
            if not cn:
                continue
            cn_lower = cn.lower()
            display_name = _first_str(attrs, "displayName") or cn
            display_lower = display_name.lower()
            if published_lookup and cn_lower not in published_lookup and display_lower not in published_lookup:
                continue
            if cn_lower in seen_tpls:
                continue
            seen_tpls.add(cn_lower)
            if display_lower in published_lookup:
                seen_tpls.add(display_lower)
            schema_raw = _first_str(attrs, "msPKI-Template-Schema-Version")
            try:
                schema_version = int(schema_raw) if schema_raw is not None else 1
            except ValueError:
                schema_version = None
            name_flags = _parse_int32_flags(_first_str(attrs, "msPKI-Certificate-Name-Flag"))
            enroll_flags = _parse_int32_flags(_first_str(attrs, "msPKI-Enrollment-Flag"))
            ekus = _all_strs(attrs, "pKIExtendedKeyUsage") + _all_strs(attrs, "msPKI-Certificate-Application-Policy")
            enrollee_supplies = (
                bool(name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
                if name_flags is not None
                else False
            )
            requires_approval = (
                bool(enroll_flags & CT_FLAG_PEND_ALL_REQUESTS)
                if enroll_flags is not None
                else False
            )
            client_auth = CLIENT_AUTH_EKU_OID in ekus
            templates.append(
                DiscoveredTemplate(
                    id=cn,
                    name=cn,
                    display_name=display_name,
                    schema_version=schema_version,
                    enrollee_supplies_subject=enrollee_supplies,
                    client_auth=client_auth,
                    requires_manager_approval=requires_approval,
                )
            )

        # Include any published template names that were missing from CN=Certificate Templates.
        for pub in published_names:
            if pub.lower() not in seen_tpls:
                seen_tpls.add(pub.lower())
                templates.append(DiscoveredTemplate(id=pub, name=pub, display_name=pub))

        # Sort so EAP-TLS-friendly (Client Auth + Custom CN/SAN) templates appear first.
        templates.sort(
            key=lambda t: (
                0 if (t.client_auth and t.enrollee_supplies_subject) else (1 if t.client_auth else 2),
                t.display_name.lower(),
                t.name.lower(),
            )
        )

        tls_peer = (
            _inspect_tls_peer(
                client.peer_chain_der,
                target_host=config.host,
                ca_pem=ca_pem,
            )
            if client.peer_chain_der
            else None
        )

        return AdcsLdapDiscovery(
            ad_domain=ad_domain,
            dns_hostname=dc_dns,
            default_naming_context=default_dn,
            configuration_naming_context=config_dn,
            discovered_cas=discovered_cas,
            selected_ca_name=selected_ca_name,
            selected_ca_dns_hostname=selected_ca_dns,
            templates=templates,
            ca_certificate_pem=ca_pem,
            ca_certificate_summary=ca_summary,
            tls_peer=tls_peer,
        )
    except AdcsLdapError:
        raise
    except socket.timeout:
        raise AdcsLdapError(
            f"AD LDAP operation timed out after {config.timeout_seconds:g}s.",
            code="timeout",
        ) from None
    except OSError as exc:
        if _is_tls_exception(exc):
            raise AdcsLdapError(_format_tls_error(exc), code="tls_error") from None
        raise AdcsLdapError(f"AD LDAP network error: {exc.strerror or exc}", code="connection_error") from None
    finally:
        client.close()


def _dedupe_ci(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        cleaned = raw.strip()
        if not cleaned:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            out.append(cleaned)
    return out


def _build_subject_candidates(
    *,
    common_name: str,
    upn: str | None,
    dns_names: tuple[str, ...] | list[str],
    email: str | None,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    cn = (common_name or "").strip()
    upn_clean = (upn or "").strip()
    email_clean = (email or "").strip()

    # User candidates
    user_upns: list[str] = []
    user_sams: list[str] = []
    user_cns: list[str] = []
    user_mails: list[str] = []

    if upn_clean and not upn_clean.split("@", 1)[0].endswith("$"):
        user_upns.append(upn_clean)
        prefix = upn_clean.split("@", 1)[0].strip()
        if prefix:
            user_sams.append(prefix)
            user_cns.append(prefix)
    if email_clean:
        user_mails.append(email_clean)
    if cn:
        if "\\" in cn:
            _, acct = cn.split("\\", 1)
            acct = acct.strip()
            if acct and not acct.endswith("$"):
                user_sams.append(acct)
                user_cns.append(acct)
        elif "@" in cn:
            prefix = cn.split("@", 1)[0].strip()
            if prefix and not prefix.endswith("$"):
                user_upns.append(cn)
                user_sams.append(prefix)
                user_cns.append(prefix)
        elif not cn.lower().startswith("host/"):
            user_cns.append(cn)
            if not cn.endswith("$"):
                user_sams.append(cn)

    # Computer candidates
    comp_dns: list[str] = []
    comp_shorts: list[str] = []

    def _add_host_token(raw: str) -> None:
        tok = raw.strip()
        if not tok:
            return
        if tok.lower().startswith("host/"):
            tok = tok[5:].strip()
        if "\\" in tok:
            tok = tok.split("\\", 1)[1].strip()
        if "@" in tok:
            left = tok.split("@", 1)[0].strip()
            if left.endswith("$"):
                tok = left[:-1].strip()
            else:
                return
        tok = tok.rstrip(".")
        if not tok:
            return
        if "." in tok:
            comp_dns.append(tok)
            short = tok.split(".", 1)[0].rstrip("$").strip()
            if short:
                comp_shorts.append(short)
        else:
            short = tok.rstrip("$").strip()
            if short:
                comp_shorts.append(short)

    for d in dns_names or ():
        _add_host_token(d)
    if cn:
        _add_host_token(cn)
    if upn_clean and upn_clean.split("@", 1)[0].endswith("$"):
        _add_host_token(upn_clean)

    user_cands = {
        "upn": _dedupe_ci(user_upns),
        "sam": _dedupe_ci(user_sams),
        "cn": _dedupe_ci(user_cns),
        "mail": _dedupe_ci(user_mails),
    }
    comp_cands = {
        "dns": _dedupe_ci(comp_dns),
        "short": _dedupe_ci(comp_shorts),
    }
    return user_cands, comp_cands


def _select_unambiguous_subject(
    entries: list[tuple[str, dict[str, list[bytes]]]],
    *,
    object_kind: Literal["user", "computer"],
    cands: dict[str, list[str]],
) -> AdSubjectLookupResult | None:
    if not entries:
        return None
    tiered: list[tuple[int, AdSubjectLookupResult]] = []
    seen_dns: set[str] = set()

    if object_kind == "user":
        upn_set = {v.lower() for v in cands["upn"]}
        sam_set = {v.lower() for v in cands["sam"]}
        cn_set = {v.lower() for v in cands["cn"]}
        mail_set = {v.lower() for v in cands["mail"]}
    else:
        dns_set = {v.lower() for v in cands["dns"]}
        sam_set = {f"{v.lower()}$" for v in cands["short"]}
        cn_set = {v.lower() for v in cands["short"]}

    for entry_dn, attrs in entries:
        dn = _first_str(attrs, "distinguishedName") or entry_dn.strip()
        if not dn:
            continue
        try:
            parsed = x509.Name.from_rfc4514_string(dn)
            if not parsed.rdns:
                continue
            canonical_dn = parsed.rfc4514_string()
        except ValueError:
            continue
        dn_key = canonical_dn.lower()
        if dn_key in seen_dns:
            continue
        seen_dns.add(dn_key)

        cn = _first_str(attrs, "cn")
        sam = _first_str(attrs, "sAMAccountName")
        upn = _first_str(attrs, "userPrincipalName")
        dns_host = _first_str(attrs, "dNSHostName")
        mail = _first_str(attrs, "mail")
        raw_sids = attrs.get("objectsid")
        object_sid = decode_windows_sid(raw_sids[0]) if raw_sids else None

        tier: int | None = None
        if object_kind == "user":
            if upn and upn.lower() in upn_set:
                tier = 0
            elif sam and sam.lower() in sam_set:
                tier = 1
            elif cn and cn.lower() in cn_set:
                tier = 2
            elif mail and mail.lower() in mail_set:
                tier = 3
        else:
            if dns_host and dns_host.rstrip(".").lower() in dns_set:
                tier = 0
            elif sam and sam.lower() in sam_set:
                tier = 1
            elif cn and cn.lower() in cn_set:
                tier = 2

        if tier is None:
            continue
        tiered.append((
            tier,
            AdSubjectLookupResult(
                distinguished_name=canonical_dn,
                object_kind=object_kind,
                cn=cn,
                sam_account_name=sam,
                user_principal_name=upn,
                dns_hostname=dns_host,
                mail=mail,
                object_sid=object_sid,
            ),
        ))

    if not tiered:
        return None
    best_tier = min(t for t, _ in tiered)
    best = [res for t, res in tiered if t == best_tier]
    if len(best) != 1:
        return None
    return best[0]


def lookup_ad_subject_dn_sync(
    config: AdcsLdapConfig,
    *,
    common_name: str,
    upn: str | None = None,
    dns_names: tuple[str, ...] | list[str] = (),
    email: str | None = None,
    prefer_kind: Literal["auto", "user", "computer"] = "auto",
) -> AdSubjectLookupResult | None:
    """Resolve an unambiguous Active Directory Distinguished Name for a user or computer CSR identity."""
    user_cands, comp_cands = _build_subject_candidates(
        common_name=common_name,
        upn=upn,
        dns_names=dns_names,
        email=email,
    )
    has_user_cands = any(user_cands.values())
    has_comp_cands = any(comp_cands.values())
    if not has_user_cands and not has_comp_cands:
        return None

    if prefer_kind == "user":
        order: list[Literal["user", "computer"]] = ["user"]
    elif prefer_kind == "computer":
        order = ["computer"]
    else:
        cn_clean = (common_name or "").strip()
        upn_clean = (upn or "").strip()
        looks_computer = (
            bool(dns_names)
            or cn_clean.lower().startswith("host/")
            or cn_clean.endswith("$")
            or (bool(upn_clean) and upn_clean.split("@", 1)[0].endswith("$"))
        )
        looks_user = bool(upn_clean) and not upn_clean.split("@", 1)[0].endswith("$") and not dns_names
        if looks_computer and not looks_user:
            order = ["computer", "user"]
        else:
            order = ["user", "computer"]

    client = _LdapClient(config)
    try:
        client.connect_and_bind()
        root_entries = client.search(
            base_dn="",
            scope=0,
            filter_ber=encode_filter_present("objectClass"),
            attributes=["defaultNamingContext"],
        )
        root_attrs = root_entries[0][1] if root_entries else {}
        default_dn = _first_str(root_attrs, "defaultNamingContext")
        if not default_dn:
            return None

        attrs = [
            "distinguishedName",
            "cn",
            "sAMAccountName",
            "userPrincipalName",
            "dNSHostName",
            "mail",
            "objectSid",
            "objectClass",
        ]

        for kind in order:
            if kind == "user":
                or_terms: list[bytes] = []
                for v in user_cands["sam"]:
                    or_terms.append(encode_filter_equality("sAMAccountName", v))
                for v in user_cands["upn"]:
                    or_terms.append(encode_filter_equality("userPrincipalName", v))
                for v in user_cands["cn"]:
                    or_terms.append(encode_filter_equality("cn", v))
                for v in user_cands["mail"]:
                    or_terms.append(encode_filter_equality("mail", v))
                if not or_terms:
                    continue
                filt = encode_filter_and([
                    encode_filter_equality("objectClass", "user"),
                    encode_filter_not(encode_filter_equality("objectClass", "computer")),
                    encode_filter_or(or_terms) if len(or_terms) > 1 else or_terms[0],
                ])
                entries = client.search(
                    base_dn=default_dn,
                    scope=2,
                    filter_ber=filt,
                    attributes=attrs,
                    size_limit=5,
                    allow_not_found=True,
                )
                if entries:
                    return _select_unambiguous_subject(entries, object_kind="user", cands=user_cands)
            else:
                or_terms = []
                for v in comp_cands["dns"]:
                    or_terms.append(encode_filter_equality("dNSHostName", v))
                for v in comp_cands["short"]:
                    or_terms.append(encode_filter_equality("sAMAccountName", f"{v}$"))
                    or_terms.append(encode_filter_equality("cn", v))
                if not or_terms:
                    continue
                filt = encode_filter_and([
                    encode_filter_equality("objectClass", "computer"),
                    encode_filter_or(or_terms) if len(or_terms) > 1 else or_terms[0],
                ])
                entries = client.search(
                    base_dn=default_dn,
                    scope=2,
                    filter_ber=filt,
                    attributes=attrs,
                    size_limit=5,
                    allow_not_found=True,
                )
                if entries:
                    return _select_unambiguous_subject(entries, object_kind="computer", cands=comp_cands)
        return None
    finally:
        client.close()
