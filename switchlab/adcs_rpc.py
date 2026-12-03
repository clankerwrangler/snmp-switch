"""Pure-Python Native Windows AD CS client ([MS-ICPR] ICertPassage over SMB2/3 + AD LDAP).

Implements:
  - SMB2/SMB3 named pipe \\pipe\\cert via smbprotocol (MIT, pure-Python, NTLMv2, SMB3 encryption).
  - DCE/RPC v5 connection-oriented Bind / BindAck / Auth3 / Request / Response / Fault
    with RPC_C_AUTHN_WINNT (0x0A) + RPC_C_AUTHN_LEVEL_PKT_PRIVACY (0x06) via pyspnego.
  - NDR32 marshaling/unmarshaling for ICertPassage::CertServerRequest (Opnum 0,
    interface 91ae6020-9e3c-11cf-8d7c-00aa00c091be v0.0).
  - AD LDAPv3 discovery (switchlab.adcs_ldap) for domain, Enterprise CAs, CA chain, and V1-V4 templates.
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import ipaddress
import re
import socket
import struct
from typing import Literal, Protocol
from urllib.parse import urlsplit
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from smbprotocol.connection import Connection
from smbprotocol.exceptions import (
    BufferOverflow,
    LogonFailure,
    ObjectNameNotFound,
    SMBAuthenticationError,
    SMBException,
    SMBResponseException,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    FilePipePrinterAccessMask,
    ImpersonationLevel,
    Open,
    SMB2ReadResponse,
    ShareAccess,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
import spnego
from spnego.exceptions import SpnegoError
from spnego.iov import BufferType

from .adcs_ldap import AdcsLdapConfig, AdcsLdapError, discover_adcs_via_ldap_sync
from .certsrv import (
    DiscoveryResult,
    EnrollmentOutcome,
    _format_hresult_error,
    normalize_template_name,
)
from .csr import MAX_CERTIFICATE_BYTES, parse_signed_certificate_bundle, public_key_spki

# [MS-ICPR] ICertPassage RPC interface & NDR32 transfer syntax
ICERTPASSAGE_UUID = uuid.UUID("91ae6020-9e3c-11cf-8d7c-00aa00c091be")
ICERTPASSAGE_VERS_MAJOR = 0
ICERTPASSAGE_VERS_MINOR = 0

NDR32_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
NDR32_VERS_MAJOR = 2
NDR32_VERS_MINOR = 0

# DCE/RPC v5 PDU types ([C706] §12.6 / [MS-RPCE])
PTYPE_REQUEST = 0
PTYPE_RESPONSE = 2
PTYPE_FAULT = 3
PTYPE_BIND = 11
PTYPE_BIND_ACK = 12
PTYPE_BIND_NAK = 13
PTYPE_ALTER_CONTEXT = 14
PTYPE_ALTER_CONTEXT_RESP = 15
PTYPE_AUTH3 = 16

# DCE/RPC v5 PDU flags
PFC_FIRST_FRAG = 0x01
PFC_LAST_FRAG = 0x02
PFC_SUPPORT_HEADER_SIGN = 0x04

# DCE/RPC v5 security constants ([MS-RPCE] §2.2.1.1.7–8)
RPC_C_AUTHN_WINNT = 0x0A
RPC_C_AUTHN_LEVEL_PKT_PRIVACY = 0x06
NTLM_SIG_LENGTH = 16

# [MS-ICPR] / [MS-WCCE] CertServerRequest disposition codes
CR_DISP_INCOMPLETE = 0
CR_DISP_ERROR = 1
CR_DISP_DENIED = 2
CR_DISP_ISSUED = 3
CR_DISP_ISSUED_OUT_OF_BAND = 4
CR_DISP_UNDER_SUBMISSION = 5
CR_DISP_REVOKED = 6

MAX_RPC_STUB_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FRAG = 4280
_REQ_ID_STRICT_RE = re.compile(r"^\d{1,10}$")

_RPC_FAULT_MESSAGES: dict[int, str] = {
    0x00000005: "Access denied on AD CS RPC interface (0x00000005). Verify enrollment permissions and RPC packet privacy.",
    0x80070005: "Access denied by AD CS RPC service (0x80070005). Verify account permissions on the CA and template.",
    0x1C010002: "AD CS RPC service rejected the operation (nca_s_op_rng_error).",
    0x1C010003: "ICertPassage RPC interface is not registered on \\pipe\\cert (nca_s_unk_if).",
    0x1C00001A: "AD CS RPC call failed with invalid stub data (nca_s_fault_ndr).",
}


class AdcsRpcError(Exception):
    """Structured, secret-free error returned from native AD CS (MS-ICPR / AD LDAP) operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "rpc_error",
        hresult: str | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.hresult = hresult


@dataclass(frozen=True)
class AdcsRpcConfig:
    host: str
    port: int
    username: str
    password: str = field(repr=False)
    ca_name: str | None = None
    ldap_host: str | None = None
    ldap_port: int | None = None
    ldap_transport: Literal["sasl", "ldaps", "starttls"] = "sasl"
    tls_verify: Literal["system", "trust_bundle", "insecure", "none"] = "none"
    tls_trust_pem: str | None = field(default=None, repr=False)
    timeout_seconds: float = 15.0

    def effective_ldap_config(self) -> AdcsLdapConfig:
        l_host = self.ldap_host or self.host
        if self.ldap_port is not None:
            l_port = self.ldap_port
        else:
            l_port = 636 if self.ldap_transport == "ldaps" else 389
        return AdcsLdapConfig(
            host=l_host,
            port=l_port,
            transport=self.ldap_transport,
            username=self.username,
            password=self.password,
            tls_verify=self.tls_verify,
            tls_trust_pem=self.tls_trust_pem,
            timeout_seconds=self.timeout_seconds,
        )


# ---------------------------------------------------------------------------
# URL, host, and CA name normalization
# ---------------------------------------------------------------------------


def _parse_host_port_value(
    raw: str,
    *,
    allowed_schemes: tuple[str, ...],
    field_label: str,
) -> tuple[str | None, str, int | None]:
    """Validate bare host[:port], [ipv6][:port], or scheme://host[:port].

    Returns (explicit_scheme_or_None, normalized_host, port_or_None).
    """
    if not isinstance(raw, str):
        raise ValueError(f"{field_label} must be a string")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{field_label} is required")
    if len(cleaned) > 512:
        raise ValueError(f"{field_label} must be at most 512 characters")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{field_label} cannot contain spaces or control characters")
    if "\\" in cleaned:
        raise ValueError(f"{field_label} cannot contain backslashes")
    if cleaned.startswith("/") or cleaned.startswith("//"):
        raise ValueError(f"{field_label} must include a hostname or IP address")

    explicit_scheme: str | None = None
    if "://" in cleaned:
        explicit_scheme = cleaned.split("://", 1)[0].lower()
        if explicit_scheme not in allowed_schemes:
            allowed_text = ", ".join(f"{s}://" for s in allowed_schemes)
            raise ValueError(f"{field_label} must be a bare host/IP or use {allowed_text}")
        candidate = cleaned
    else:
        try:
            bare_ip = ipaddress.ip_address(cleaned)
        except ValueError:
            bare_ip = None
        if isinstance(bare_ip, ipaddress.IPv6Address):
            candidate = f"{allowed_schemes[0]}://[{cleaned}]"
        else:
            if "/" in cleaned or "?" in cleaned or "#" in cleaned:
                raise ValueError(f"{field_label} cannot contain a path, query, or fragment")
            if cleaned.startswith("["):
                close_idx = cleaned.find("]")
                if close_idx < 0:
                    raise ValueError(f"{field_label} contains an invalid IPv6 address")
                rest = cleaned[close_idx + 1 :]
                if rest and (not rest.startswith(":") or len(rest) == 1 or not rest[1:].isdigit()):
                    raise ValueError(f"{field_label} contains an invalid port")
            elif ":" in cleaned:
                if cleaned.count(":") > 1:
                    raise ValueError(f"{field_label} must bracket IPv6 addresses (e.g. [2001:db8::1]:445)")
                _, port_part = cleaned.split(":", 1)
                if not port_part or not port_part.isdigit():
                    raise ValueError(f"{field_label} must be a hostname or IP with optional :port")
            candidate = f"{allowed_schemes[0]}://{cleaned}"

    parsed = urlsplit(candidate)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Do not include credentials in {field_label}; use Username and Password fields")
    if not parsed.hostname:
        raise ValueError(f"{field_label} must include a hostname or IP address")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"{field_label} cannot contain a path, query, or fragment")
    raw_netloc = parsed.netloc
    if raw_netloc.startswith("["):
        close_idx = raw_netloc.find("]")
        if close_idx >= 0 and raw_netloc[close_idx + 1 :] == ":":
            raise ValueError(f"{field_label} contains an invalid port")
    elif raw_netloc.endswith(":"):
        raise ValueError(f"{field_label} contains an invalid port")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"{field_label} contains an invalid port") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field_label} port must be 1–65535")

    return explicit_scheme, parsed.hostname, port


def normalize_adcs_rpc_url(value: str) -> str:
    """Validate and normalize an AD CS Native RPC server address into adcs://host[:port]."""
    _, host, port = _parse_host_port_value(
        value,
        allowed_schemes=("adcs",),
        field_label="CA server",
    )
    bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = f"{bracketed}:{port}" if port is not None and port != 445 else bracketed
    result = f"adcs://{netloc}"
    if len(result) > 512:
        raise ValueError("CA server URL must be at most 512 characters")
    return result


def parse_adcs_rpc_host_port(url: str) -> tuple[str, int]:
    """Return (host, port) from a normalized adcs:// URL (default SMB port 445)."""
    _, host, port = _parse_host_port_value(
        url,
        allowed_schemes=("adcs",),
        field_label="CA server",
    )
    return host, port if port is not None else 445


def normalize_ldap_host_input(
    value: str | None,
) -> tuple[str | None, int | None, Literal["ldaps", "sasl"] | None]:
    """Validate optional AD LDAP host (bare host/IP or ldap(s)://host[:port]).

    Returns (normalized_host, explicit_port_or_None, hinted_transport_or_None).
    """
    if value is None:
        return None, None, None
    cleaned = value.strip()
    if not cleaned:
        return None, None, None
    scheme, host, port = _parse_host_port_value(
        cleaned,
        allowed_schemes=("ldap", "ldaps"),
        field_label="AD LDAP host",
    )
    hinted: Literal["ldaps", "sasl"] | None = None
    if scheme == "ldaps":
        hinted = "ldaps"
    elif scheme == "ldap":
        hinted = "sasl"
    return host, port, hinted


def normalize_ca_name(value: str | None) -> str | None:
    """Validate optional AD CS CA common name (also tolerates 'server\\CAName' config strings)."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if "\\" in cleaned:
        # Extract CA common name if user pasted certutil's 'host\\CAName' config string.
        parts = cleaned.split("\\")
        if len(parts) != 2 or not parts[1].strip():
            raise ValueError("CA name must be the CA common name (e.g. corp-DC01-CA)")
        cleaned = parts[1].strip()
    if len(cleaned) > 128:
        raise ValueError("CA name must be at most 128 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("CA name cannot contain control characters")
    return cleaned


# ---------------------------------------------------------------------------
# NDR32 marshaling / unmarshaling for [MS-ICPR] CertServerRequest (Opnum 0)
# ---------------------------------------------------------------------------


def _pad4(buf: bytearray) -> None:
    rem = len(buf) & 3
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def _align4(offset: int) -> int:
    rem = offset & 3
    return offset + ((4 - rem) if rem else 0)


def _pack_ndr_wstring_unique(buf: bytearray, text: str | None, referent_id: int) -> None:
    """Marshal [in, string, unique] const wchar_t* (NDR32 conformant varying UTF-16LE string)."""
    _pad4(buf)
    if text is None:
        buf.extend(struct.pack("<I", 0))
        return
    raw_u16 = (text + "\x00").encode("utf-16-le")
    char_count = len(raw_u16) // 2
    buf.extend(struct.pack("<IIII", referent_id, char_count, 0, char_count))
    buf.extend(raw_u16)
    _pad4(buf)


def _pack_certtransblob(buf: bytearray, blob: bytes, referent_id: int) -> None:
    """Marshal [in, ref] const CERTTRANSBLOB* (cb, unique size_is(cb) pb)."""
    _pad4(buf)
    cb = len(blob)
    if cb == 0:
        buf.extend(struct.pack("<II", 0, 0))
        return
    buf.extend(struct.pack("<III", cb, referent_id, cb))
    buf.extend(blob)
    _pad4(buf)


def _unpack_certtransblob(stub: bytes, offset: int) -> tuple[bytes, int]:
    """Unmarshal [out, ref] CERTTRANSBLOB* from NDR32 response stub."""
    offset = _align4(offset)
    if offset + 8 > len(stub):
        raise AdcsRpcError("AD CS RPC response ended unexpectedly while reading CERTTRANSBLOB header.", code="protocol_error")
    cb, pb_ref = struct.unpack_from("<II", stub, offset)
    offset += 8
    if pb_ref == 0:
        return b"", offset
    if offset + 4 > len(stub):
        raise AdcsRpcError("AD CS RPC response ended unexpectedly while reading CERTTRANSBLOB array length.", code="protocol_error")
    max_count = struct.unpack_from("<I", stub, offset)[0]
    offset += 4
    byte_len = cb if cb else max_count
    if byte_len > MAX_RPC_STUB_BYTES or offset + byte_len > len(stub):
        raise AdcsRpcError("AD CS RPC response contained an invalid CERTTRANSBLOB length.", code="protocol_error")
    data = stub[offset : offset + byte_len]
    offset = _align4(offset + byte_len)
    return data, offset


def encode_cert_server_request(
    *,
    authority: str,
    request_id: int,
    csr_der: bytes,
    template: str | None = None,
    flags: int = 0,
) -> bytes:
    """Encode NDR32 request stub for ICertPassage::CertServerRequest (Opnum 0)."""
    buf = bytearray()
    # [in] DWORD dwFlags
    buf.extend(struct.pack("<I", flags & 0xFFFFFFFF))
    # [in, string, unique] const wchar_t* pwszAuthority
    _pack_ndr_wstring_unique(buf, authority, referent_id=0x00020000)
    # [in, out, ref] DWORD* pdwRequestId (top-level [ref] -> no referent ID)
    buf.extend(struct.pack("<I", request_id & 0xFFFFFFFF))
    # [in, ref] const CERTTRANSBLOB* pctbAttribs
    if template:
        attribs_blob = f"CertificateTemplate:{template}\n\x00".encode("utf-16-le")
    else:
        attribs_blob = b""
    _pack_certtransblob(buf, attribs_blob, referent_id=0x00020004)
    # [in, ref] const CERTTRANSBLOB* pctbRequest
    _pack_certtransblob(buf, csr_der, referent_id=0x00020008)
    return bytes(buf)


@dataclass(frozen=True)
class CertServerResponse:
    request_id: int
    disposition: int
    cert_chain_blob: bytes
    encoded_cert_blob: bytes
    disposition_message: str
    hresult: int


def decode_cert_server_response(stub: bytes) -> CertServerResponse:
    """Decode NDR32 response stub for ICertPassage::CertServerRequest (Opnum 0)."""
    if len(stub) < 8:
        raise AdcsRpcError("AD CS RPC response stub is too short.", code="protocol_error")
    request_id, disposition = struct.unpack_from("<II", stub, 0)
    offset = 8
    cert_chain_blob, offset = _unpack_certtransblob(stub, offset)
    encoded_cert_blob, offset = _unpack_certtransblob(stub, offset)
    disp_msg_blob, offset = _unpack_certtransblob(stub, offset)
    offset = _align4(offset)
    if offset + 4 > len(stub):
        raise AdcsRpcError("AD CS RPC response stub is missing return HRESULT.", code="protocol_error")
    hresult = struct.unpack_from("<I", stub, offset)[0]
    disp_msg = ""
    if disp_msg_blob:
        # Windows returns UTF-16LE NUL-terminated message; decode cleanly even if odd trailing byte.
        trimmed = disp_msg_blob[: len(disp_msg_blob) - (len(disp_msg_blob) % 2)]
        disp_msg = trimmed.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
    return CertServerResponse(
        request_id=request_id,
        disposition=disposition,
        cert_chain_blob=cert_chain_blob,
        encoded_cert_blob=encoded_cert_blob,
        disposition_message=disp_msg,
        hresult=hresult,
    )


# ---------------------------------------------------------------------------
# DCE/RPC v5 transport framing + NTLMSSP PKT_PRIVACY (header signing + sealing)
# ---------------------------------------------------------------------------


def _smb_unc_host(host: str) -> str:
    """Format a hostname, IPv4, or IPv6 literal for a Windows SMB UNC path (\\\\<host>\\IPC$).

    Windows UNC paths cannot contain raw IPv6 colons and instead use the
    ``*.ipv6-literal.net`` encoding (``:`` -> ``-``, optional ``%zone`` -> ``s<zone>``).
    """
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    addr_part, sep, zone = cleaned.partition("%")
    try:
        ip = ipaddress.ip_address(addr_part)
    except ValueError:
        return cleaned
    if isinstance(ip, ipaddress.IPv6Address):
        literal = ip.compressed.replace(":", "-")
        if sep and zone:
            literal = f"{literal}s{zone}"
        return f"{literal}.ipv6-literal.net"
    return ip.compressed


class _PipeTransport(Protocol):
    def write(self, data: bytes) -> None: ...
    def read(self, max_bytes: int) -> bytes: ...
    def close(self) -> None: ...


class _SmbNamedPipeTransport:
    """SMB2/SMB3 named pipe wrapper around smbprotocol (\\pipe\\cert on IPC$)."""

    def __init__(self, config: AdcsRpcConfig):
        self._config = config
        self._conn: Connection | None = None
        self._session: Session | None = None
        self._tree: TreeConnect | None = None
        self._pipe: Open | None = None
        self._max_read = 65536

    def connect(self) -> None:
        cfg = self._config
        conn = Connection(uuid.uuid4(), cfg.host, cfg.port, require_signing=True)
        conn._receive_timeout = max(3, int(cfg.timeout_seconds))
        self._conn = conn
        try:
            conn.connect(timeout=cfg.timeout_seconds)
            session = Session(
                conn,
                username=cfg.username,
                password=cfg.password,
                require_encryption=False,
                auth_protocol="ntlm",
            )
            session.connect()
            self._session = session
            unc_host = _smb_unc_host(cfg.host)
            tree = TreeConnect(session, f"\\\\{unc_host}\\IPC$")
            tree.connect()
            self._tree = tree
            pipe = Open(tree, "cert")
            pipe.create(
                ImpersonationLevel.Impersonation,
                FilePipePrinterAccessMask.FILE_READ_DATA
                | FilePipePrinterAccessMask.FILE_WRITE_DATA
                | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES,
                0,
                ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
                CreateDisposition.FILE_OPEN,
                CreateOptions.FILE_NON_DIRECTORY_FILE,
            )
            self._pipe = pipe
            self._max_read = min(65536, conn.max_read_size or 65536)
        except (LogonFailure, SMBAuthenticationError) as exc:
            self.close()
            raise AdcsRpcError(
                "SMB/RPC authentication failed. Check username (e.g. LAB\\enroll-svc or enroll@corp.example) and password.",
                code="auth_failed",
            ) from None
        except ObjectNameNotFound:
            self.close()
            raise AdcsRpcError(
                "Named pipe \\pipe\\cert was not found on the target server. "
                "Verify that Active Directory Certificate Services (CertSvc) is installed and running on this host.",
                code="not_found",
            ) from None
        except SMBResponseException as exc:
            self.close()
            raise AdcsRpcError(
                f"SMB connection to \\pipe\\cert was rejected by the server ({exc.status.name if hasattr(exc, 'status') else exc}).",
                code="connection_error",
            ) from None
        except (socket.timeout, TimeoutError):
            self.close()
            raise AdcsRpcError(
                f"Timed out connecting to AD CS SMB/RPC at {cfg.host}:{cfg.port} after {cfg.timeout_seconds:g}s.",
                code="timeout",
            ) from None
        except ValueError as exc:
            self.close()
            lower_msg = str(exc).lower()
            if "timed out" in lower_msg or "timeout" in lower_msg or isinstance(exc.__cause__, (socket.timeout, TimeoutError)):
                raise AdcsRpcError(
                    f"Timed out connecting to AD CS SMB/RPC at {cfg.host}:{cfg.port} after {cfg.timeout_seconds:g}s.",
                    code="timeout",
                ) from None
            raise AdcsRpcError(
                f"Could not connect to AD CS SMB/RPC at {cfg.host}:{cfg.port}: {exc}",
                code="connection_error",
            ) from None
        except (SMBException, OSError) as exc:
            self.close()
            lower_msg = str(exc).lower()
            if "timed out" in lower_msg or "timeout" in lower_msg:
                raise AdcsRpcError(
                    f"Timed out connecting to AD CS SMB/RPC at {cfg.host}:{cfg.port} after {cfg.timeout_seconds:g}s.",
                    code="timeout",
                ) from None
            raise AdcsRpcError(
                f"Could not connect to AD CS SMB/RPC at {cfg.host}:{cfg.port}: {exc}",
                code="connection_error",
            ) from None

    def write(self, data: bytes) -> None:
        assert self._pipe is not None
        try:
            self._pipe.write(data, 0)
        except SMBException as exc:
            raise AdcsRpcError(f"Failed writing RPC request to \\pipe\\cert: {exc}", code="connection_error") from None

    def read(self, max_bytes: int) -> bytes:
        assert self._pipe is not None
        to_read = min(max_bytes, self._max_read)
        try:
            return self._pipe.read(0, to_read)
        except BufferOverflow as exc:
            read_resp = SMB2ReadResponse()
            read_resp.unpack(exc.header["data"].get_value())
            return read_resp["buffer"].get_value()
        except SMBException as exc:
            raise AdcsRpcError(f"Failed reading RPC response from \\pipe\\cert: {exc}", code="connection_error") from None

    def close(self) -> None:
        for obj, method in (
            (self._pipe, "close"),
            (self._tree, "disconnect"),
            (self._session, "disconnect"),
            (self._conn, "disconnect"),
        ):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        self._pipe = None
        self._tree = None
        self._session = None
        self._conn = None


def _build_common_header(
    ptype: int,
    flags: int,
    frag_length: int,
    auth_length: int,
    call_id: int,
) -> bytes:
    return struct.pack(
        "<BBBB4sHHI",
        5,  # rpc_vers
        0,  # rpc_vers_minor
        ptype,
        flags,
        b"\x10\x00\x00\x00",  # NDR little-endian, ASCII, IEEE float
        frag_length,
        auth_length,
        call_id,
    )


def _build_sec_trailer(
    auth_type: int,
    auth_level: int,
    auth_pad_len: int,
    auth_context_id: int,
) -> bytes:
    return struct.pack("<BBBBI", auth_type, auth_level, auth_pad_len, 0, auth_context_id)


class _DceRpcClient:
    """Connection-oriented DCE/RPC v5 client for ICertPassage with NTLMSSP PKT_PRIVACY."""

    def __init__(
        self,
        pipe: _PipeTransport,
        *,
        host: str,
        username: str,
        password: str,
        require_privacy: bool = True,
    ):
        self._pipe = pipe
        self._host = host
        self._username = username
        self._password = password
        self._require_privacy = require_privacy
        self._call_id = 0
        self._auth_context_id = 1
        self._max_xmit_frag = DEFAULT_MAX_FRAG
        self._max_recv_frag = DEFAULT_MAX_FRAG
        self._header_sign = False
        self._ntlm_ctx: spnego.ContextProxy | None = None
        self._rx_buf = bytearray()

    def _next_call_id(self) -> int:
        self._call_id += 1
        return self._call_id

    def _recv_pdu(self) -> bytes:
        while len(self._rx_buf) < 16:
            chunk = self._pipe.read(max(self._max_recv_frag, 8192))
            if not chunk:
                raise AdcsRpcError("AD CS RPC pipe closed before a complete PDU header arrived.", code="connection_error")
            self._rx_buf.extend(chunk)
        frag_length = struct.unpack_from("<H", self._rx_buf, 8)[0]
        if frag_length < 16 or frag_length > 65535:
            raise AdcsRpcError(f"AD CS RPC server sent an invalid fragment length ({frag_length}).", code="protocol_error")
        while len(self._rx_buf) < frag_length:
            chunk = self._pipe.read(max(frag_length - len(self._rx_buf), 4096))
            if not chunk:
                raise AdcsRpcError("AD CS RPC pipe closed mid-fragment.", code="connection_error")
            self._rx_buf.extend(chunk)
        pdu = bytes(self._rx_buf[:frag_length])
        del self._rx_buf[:frag_length]
        return pdu

    def bind(self) -> None:
        call_id = self._next_call_id()
        # Bind body (without 16-byte common header):
        # max_xmit_frag(2) + max_recv_frag(2) + assoc_group_id(4)
        # + n_context_elem(1) + reserved(1) + reserved2(2)
        # + p_cont_id(2) + n_transfer_syn(1) + reserved(1)
        # + abstract_syntax(20) + transfer_syntax(20) = 56 bytes (total 72 bytes, 4-byte aligned).
        bind_body = bytearray()
        bind_body.extend(struct.pack("<HHI", DEFAULT_MAX_FRAG, DEFAULT_MAX_FRAG, 0))
        bind_body.extend(struct.pack("<BBH", 1, 0, 0))
        bind_body.extend(struct.pack("<HBB", 0, 1, 0))
        bind_body.extend(ICERTPASSAGE_UUID.bytes_le)
        bind_body.extend(struct.pack("<HH", ICERTPASSAGE_VERS_MAJOR, ICERTPASSAGE_VERS_MINOR))
        bind_body.extend(NDR32_UUID.bytes_le)
        bind_body.extend(struct.pack("<HH", NDR32_VERS_MAJOR, NDR32_VERS_MINOR))

        auth_section = b""
        auth_length = 0
        flags = PFC_FIRST_FRAG | PFC_LAST_FRAG

        if self._require_privacy:
            flags |= PFC_SUPPORT_HEADER_SIGN
            try:
                ctx = spnego.client(
                    username=self._username,
                    password=self._password,
                    hostname=self._host,
                    service="RPCSS",
                    protocol="ntlm",
                    context_req=(
                        spnego.ContextReq.integrity
                        | spnego.ContextReq.confidentiality
                        | spnego.ContextReq.sequence_detect
                        | spnego.ContextReq.replay_detect
                        | spnego.ContextReq.dce_style
                    ),
                )
                type1 = ctx.step()
            except SpnegoError as exc:
                raise AdcsRpcError(f"DCE/RPC NTLM initialization failed: {exc}", code="auth_failed") from None
            if not type1:
                raise AdcsRpcError("DCE/RPC NTLM failed to generate Type 1 negotiate token.", code="auth_failed")
            self._ntlm_ctx = ctx
            pad_len = (-len(bind_body)) & 3
            bind_body.extend(b"\x00" * pad_len)
            sec_trailer = _build_sec_trailer(
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                pad_len,
                self._auth_context_id,
            )
            auth_section = sec_trailer + type1
            auth_length = len(type1)

        frag_length = 16 + len(bind_body) + len(auth_section)
        hdr = _build_common_header(PTYPE_BIND, flags, frag_length, auth_length, call_id)
        self._pipe.write(hdr + bytes(bind_body) + auth_section)

        ack = self._recv_pdu()
        vers, _, ptype, ack_flags, _, ack_frag_len, ack_auth_len, _ = struct.unpack_from("<BBBB4sHHI", ack, 0)
        if vers != 5:
            raise AdcsRpcError("AD CS server returned an unsupported DCE/RPC version.", code="protocol_error")
        if ptype == PTYPE_BIND_NAK:
            reason = struct.unpack_from("<H", ack, 16)[0] if len(ack) >= 18 else 0
            raise AdcsRpcError(
                f"AD CS RPC server rejected ICertPassage bind (BIND_NAK reason {reason}).",
                code="rpc_error",
            )
        if ptype != PTYPE_BIND_ACK:
            raise AdcsRpcError(f"AD CS RPC server returned unexpected PDU type {ptype} during bind.", code="protocol_error")

        if len(ack) < 28:
            raise AdcsRpcError("AD CS RPC server returned a truncated BIND_ACK PDU.", code="protocol_error")
        srv_xmit, srv_recv, _assoc = struct.unpack_from("<HHI", ack, 16)
        self._max_xmit_frag = max(512, min(DEFAULT_MAX_FRAG, srv_xmit or DEFAULT_MAX_FRAG))
        self._max_recv_frag = max(512, min(DEFAULT_MAX_FRAG, srv_recv or DEFAULT_MAX_FRAG))
        self._header_sign = bool(ack_flags & PFC_SUPPORT_HEADER_SIGN)

        # Parse sec_addr + p_result_list
        sec_addr_len = struct.unpack_from("<H", ack, 24)[0]
        off = _align4(26 + sec_addr_len)
        if off + 4 > ack_frag_len:
            raise AdcsRpcError("AD CS RPC BIND_ACK missing context negotiation results.", code="protocol_error")
        n_results = ack[off]
        off += 4
        if n_results < 1 or off + 24 > ack_frag_len:
            raise AdcsRpcError("AD CS RPC BIND_ACK returned zero accepted contexts.", code="protocol_error")
        res_code, res_reason = struct.unpack_from("<HH", ack, off)
        if res_code != 0:
            raise AdcsRpcError(
                f"AD CS server rejected ICertPassage abstract/transfer syntax (result={res_code}, reason={res_reason}).",
                code="rpc_error",
            )

        if self._require_privacy:
            assert self._ntlm_ctx is not None
            if ack_auth_len == 0 or ack_frag_len < 16 + 8 + ack_auth_len:
                raise AdcsRpcError(
                    "AD CS RPC server did not return an NTLM challenge during PKT_PRIVACY bind.",
                    code="auth_failed",
                )
            type2 = ack[ack_frag_len - ack_auth_len : ack_frag_len]
            try:
                type3 = self._ntlm_ctx.step(type2)
            except SpnegoError as exc:
                raise AdcsRpcError(f"DCE/RPC NTLM challenge authentication failed: {exc}", code="auth_failed") from None
            if not type3:
                raise AdcsRpcError("DCE/RPC NTLM did not produce a Type 3 authenticate token.", code="auth_failed")

            # Send AUTH3 PDU (no server response per [MS-RPCE] §2.2.2.4)
            auth3_flags = PFC_FIRST_FRAG | PFC_LAST_FRAG | (PFC_SUPPORT_HEADER_SIGN if self._header_sign else 0)
            auth3_pad = b"\x00\x00\x00\x00"  # 4-byte reserved pad in rpc_auth_3
            sec_trailer = _build_sec_trailer(
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                0,
                self._auth_context_id,
            )
            auth3_frag_len = 16 + len(auth3_pad) + len(sec_trailer) + len(type3)
            auth3_hdr = _build_common_header(PTYPE_AUTH3, auth3_flags, auth3_frag_len, len(type3), call_id)
            self._pipe.write(auth3_hdr + auth3_pad + sec_trailer + type3)

    def _seal_pdu(self, header: bytes, stub_chunk: bytes) -> bytes:
        if not self._require_privacy or self._ntlm_ctx is None:
            return header + stub_chunk
        auth_pad_len = (-len(stub_chunk)) & 15
        padded_stub = stub_chunk + (b"\x00" * auth_pad_len)
        sec_trailer = _build_sec_trailer(
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            auth_pad_len,
            self._auth_context_id,
        )
        frag_length = len(header) + len(padded_stub) + len(sec_trailer) + NTLM_SIG_LENGTH
        # Patch frag_length and auth_length into the 24-byte request header before signing.
        final_header = header[:8] + struct.pack("<HH", frag_length, NTLM_SIG_LENGTH) + header[12:]
        try:
            if self._header_sign:
                wrapped = self._ntlm_ctx.wrap_iov(
                    [
                        (BufferType.data_readonly, final_header),
                        (BufferType.data, padded_stub),
                        (BufferType.data_readonly, sec_trailer),
                        (BufferType.header, NTLM_SIG_LENGTH),
                    ]
                )
                enc_stub = wrapped.buffers[1].data
                sig = wrapped.buffers[3].data
            else:
                wrapped = self._ntlm_ctx.wrap_iov(
                    [
                        (BufferType.data, padded_stub),
                        (BufferType.header, NTLM_SIG_LENGTH),
                    ]
                )
                enc_stub = wrapped.buffers[0].data
                sig = wrapped.buffers[1].data
        except SpnegoError as exc:
            raise AdcsRpcError(f"DCE/RPC PKT_PRIVACY encryption failed: {exc}", code="auth_failed") from None
        assert enc_stub is not None and sig is not None
        return final_header + enc_stub + sec_trailer + sig

    def _unseal_pdu(self, pdu: bytes, header_len: int) -> bytes:
        frag_length, auth_length = struct.unpack_from("<HH", pdu, 8)
        if auth_length == 0:
            if self._require_privacy:
                raise AdcsRpcError("AD CS RPC server sent an unauthenticated response under PKT_PRIVACY.", code="auth_failed")
            return pdu[header_len:frag_length]
        if self._ntlm_ctx is None:
            raise AdcsRpcError("Received authenticated DCE/RPC PDU without an established NTLM context.", code="protocol_error")
        sec_off = frag_length - auth_length - 8
        if sec_off < header_len:
            raise AdcsRpcError("AD CS RPC response contained a malformed security trailer offset.", code="protocol_error")
        header = pdu[:header_len]
        enc_stub = pdu[header_len:sec_off]
        sec_trailer = pdu[sec_off : sec_off + 8]
        sig = pdu[sec_off + 8 : frag_length]
        _, _, auth_pad_len, _, _ = struct.unpack("<BBBBI", sec_trailer)
        try:
            if self._header_sign:
                unwrapped = self._ntlm_ctx.unwrap_iov(
                    [
                        (BufferType.data_readonly, header),
                        (BufferType.data, enc_stub),
                        (BufferType.data_readonly, sec_trailer),
                        (BufferType.header, sig),
                    ]
                )
                plain_padded = unwrapped.buffers[1].data
            else:
                unwrapped = self._ntlm_ctx.unwrap_iov(
                    [
                        (BufferType.data, enc_stub),
                        (BufferType.header, sig),
                    ]
                )
                plain_padded = unwrapped.buffers[0].data
        except SpnegoError as exc:
            raise AdcsRpcError(f"DCE/RPC PKT_PRIVACY verification/decryption failed: {exc}", code="auth_failed") from None
        assert plain_padded is not None
        if auth_pad_len > len(plain_padded):
            raise AdcsRpcError("AD CS RPC response contained an invalid auth_pad_length.", code="protocol_error")
        return plain_padded[: len(plain_padded) - auth_pad_len] if auth_pad_len else plain_padded

    def call(self, opnum: int, stub_data: bytes) -> bytes:
        call_id = self._next_call_id()
        # Reserve space for 24-byte header + up to 15 pad + 8 sec_trailer + 16 sig = 63 bytes.
        max_chunk = max(256, (self._max_xmit_frag - 64) & ~15)
        offset = 0
        total = len(stub_data)
        while True:
            end = min(total, offset + max_chunk)
            chunk = stub_data[offset:end]
            flags = 0
            if offset == 0:
                flags |= PFC_FIRST_FRAG
            if end >= total:
                flags |= PFC_LAST_FRAG
            alloc_hint = total - offset
            req_hdr = _build_common_header(PTYPE_REQUEST, flags, 24 + len(chunk), 0, call_id) + struct.pack(
                "<IHH", alloc_hint, 0, opnum
            )
            self._pipe.write(self._seal_pdu(req_hdr, chunk))
            offset = end
            if offset >= total:
                break

        response_stub = bytearray()
        while True:
            pdu = self._recv_pdu()
            _, _, ptype, flags, _, frag_len, auth_len, _ = struct.unpack_from("<BBBB4sHHI", pdu, 0)
            if ptype == PTYPE_FAULT:
                status = 0
                if auth_len > 0 and self._ntlm_ctx is not None:
                    # Fault PDU has 32-byte header (24 common+alloc+ctx+cancel + 4 status + 4 reserved).
                    # Wait: on Windows, fault status sits at offset 24 inside the header.
                    status = struct.unpack_from("<I", pdu, 24)[0] if len(pdu) >= 28 else 0
                elif len(pdu) >= 28:
                    status = struct.unpack_from("<I", pdu, 24)[0]
                msg = _RPC_FAULT_MESSAGES.get(
                    status,
                    f"AD CS RPC server returned a DCE/RPC fault (0x{status:08x}).",
                )
                raise AdcsRpcError(msg, code="rpc_fault", hresult=f"0x{status:08x}")
            if ptype != PTYPE_RESPONSE:
                raise AdcsRpcError(f"AD CS RPC server returned unexpected PDU type {ptype}.", code="protocol_error")
            chunk = self._unseal_pdu(pdu, 24)
            if len(response_stub) + len(chunk) > MAX_RPC_STUB_BYTES:
                raise AdcsRpcError("AD CS RPC response exceeded safety size limit.", code="protocol_error")
            response_stub.extend(chunk)
            if flags & PFC_LAST_FRAG:
                break
        return bytes(response_stub)


# ---------------------------------------------------------------------------
# High-level MS-ICPR + AD LDAP operations
# ---------------------------------------------------------------------------


def _extract_issued_certificate(
    resp: CertServerResponse,
    *,
    expected_public_key_spki: bytes | None,
) -> tuple[str, list[x509.Certificate]]:
    """Parse issued PKCS#7 chain (pctbCert) or DER leaf cert (pctbEncodedCert) and verify SPKI."""
    last_error: str | None = None
    for blob in (resp.cert_chain_blob, resp.encoded_cert_blob):
        if not blob or len(blob) > MAX_CERTIFICATE_BYTES:
            continue
        b64 = base64.b64encode(blob).decode("ascii")
        try:
            pem, certs = parse_signed_certificate_bundle(
                certificate_der=b64,
                expected_public_key_spki=expected_public_key_spki,
            )
            if expected_public_key_spki is not None and public_key_spki(certs[0].public_key()) != expected_public_key_spki:
                raise AdcsRpcError(
                    "Certificate returned by AD CS does not match the stored private key.",
                    code="key_mismatch",
                )
            return pem, certs
        except AdcsRpcError:
            raise
        except ValueError as exc:
            last_error = str(exc)
            # Detect key mismatch explicitly when SPKI fails inside parse_signed_certificate_bundle.
            if "match" in last_error.lower() and "key" in last_error.lower():
                raise AdcsRpcError(
                    "Certificate returned by AD CS does not match the stored private key.",
                    code="key_mismatch",
                ) from None
            continue
    raise AdcsRpcError(
        f"AD CS reported certificate issued (ReqID #{resp.request_id}), but the returned certificate could not be parsed"
        f"{f': {last_error}' if last_error else '.'}",
        code="protocol_error",
    )


def _interpret_cert_server_response(
    resp: CertServerResponse,
    *,
    expected_public_key_spki: bytes | None,
) -> EnrollmentOutcome:
    hresult_hex = f"0x{resp.hresult:08x}" if resp.hresult else None
    if resp.hresult != 0:
        base_msg = _format_hresult_error(hresult_hex, denied=resp.disposition in (CR_DISP_INCOMPLETE, CR_DISP_ERROR, CR_DISP_DENIED))
        if resp.disposition_message and resp.disposition_message.lower() not in base_msg.lower():
            base_msg = f"{base_msg} ({resp.disposition_message})"
        raise AdcsRpcError(base_msg, code="denied", hresult=hresult_hex)

    if resp.disposition == CR_DISP_ISSUED:
        pem, certs = _extract_issued_certificate(resp, expected_public_key_spki=expected_public_key_spki)
        return EnrollmentOutcome(
            status="issued",
            request_id=str(resp.request_id),
            certificate_pem=pem,
            chain_length=len(certs),
            subject=certs[0].subject.rfc4514_string(),
        )

    if resp.disposition == CR_DISP_UNDER_SUBMISSION:
        if resp.request_id <= 0:
            raise AdcsRpcError(
                "AD CS placed the request under submission, but did not return a valid Request ID.",
                code="protocol_error",
            )
        return EnrollmentOutcome(
            status="pending_approval",
            request_id=str(resp.request_id),
        )

    if resp.disposition in (CR_DISP_INCOMPLETE, CR_DISP_ERROR, CR_DISP_DENIED, CR_DISP_REVOKED):
        msg = _format_hresult_error(hresult_hex, denied=True)
        if resp.disposition_message and resp.disposition_message.lower() not in msg.lower():
            msg = f"{msg} ({resp.disposition_message})"
        raise AdcsRpcError(msg, code="denied", hresult=hresult_hex)

    raise AdcsRpcError(
        f"AD CS returned unexpected disposition {resp.disposition}"
        f"{f' ({resp.disposition_message})' if resp.disposition_message else ''}.",
        code="protocol_error",
        hresult=hresult_hex,
    )


def _probe_rpc_pipe_sync(config: AdcsRpcConfig) -> None:
    pipe = _SmbNamedPipeTransport(config)
    pipe.connect()
    try:
        rpc = _DceRpcClient(
            pipe,
            host=config.host,
            username=config.username,
            password=config.password,
            require_privacy=True,
        )
        rpc.bind()
    finally:
        pipe.close()


def _resolve_ca_name_sync(config: AdcsRpcConfig) -> str:
    if config.ca_name:
        return config.ca_name
    try:
        ldap_res = discover_adcs_via_ldap_sync(
            config.effective_ldap_config(),
            requested_ca_name=None,
            target_rpc_host=config.host,
        )
    except AdcsLdapError as exc:
        raise AdcsRpcError(
            f"CA name is not configured and AD LDAP auto-discovery failed: {exc.message}",
            code=exc.code,
        ) from None
    if not ldap_res.selected_ca_name:
        raise AdcsRpcError(
            "No Enterprise Certificate Authority was found in Active Directory. Enter the CA name explicitly in the CA profile.",
            code="ca_not_found",
        )
    return ldap_res.selected_ca_name


def _test_connection_sync(config: AdcsRpcConfig) -> DiscoveryResult:
    try:
        ldap_res = discover_adcs_via_ldap_sync(
            config.effective_ldap_config(),
            requested_ca_name=config.ca_name,
            target_rpc_host=config.host,
        )
    except AdcsLdapError as exc:
        raise AdcsRpcError(exc.message, code=exc.code) from None

    # Probe SMB2/3 \pipe\cert + DCE/RPC ICertPassage bind reachability.
    _probe_rpc_pipe_sync(config)

    return DiscoveryResult(
        ca_type="enterprise" if (ldap_res.discovered_cas or ldap_res.templates) else "standalone",
        templates=ldap_res.templates,
        ca_certificate_pem=ldap_res.ca_certificate_pem,
        ca_certificate_summary=ldap_res.ca_certificate_summary,
        tls_peer=ldap_res.tls_peer,
        ad_domain=ldap_res.ad_domain,
        discovered_cas=[
            {
                "name": item.name,
                "dns_hostname": item.dns_hostname,
                "template_count": len(item.templates),
                "has_ca_certificate": item.has_ca_certificate,
            }
            for item in ldap_res.discovered_cas
        ],
        resolved_ca_name=ldap_res.selected_ca_name,
        rpc_reachable=True,
    )


def _submit_csr_sync(
    config: AdcsRpcConfig,
    csr_pem: str,
    *,
    template: str | None = None,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    clean_template = normalize_template_name(template)
    try:
        csr_obj = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        csr_der = csr_obj.public_bytes(serialization.Encoding.DER)
    except Exception:
        raise AdcsRpcError("Stored CSR could not be encoded to DER PKCS#10.", code="protocol_error") from None

    authority = _resolve_ca_name_sync(config)
    req_stub = encode_cert_server_request(
        authority=authority,
        request_id=0,
        csr_der=csr_der,
        template=clean_template,
        flags=0,
    )

    pipe = _SmbNamedPipeTransport(config)
    pipe.connect()
    try:
        rpc = _DceRpcClient(
            pipe,
            host=config.host,
            username=config.username,
            password=config.password,
            require_privacy=True,
        )
        rpc.bind()
        resp_stub = rpc.call(0, req_stub)
    finally:
        pipe.close()

    resp = decode_cert_server_response(resp_stub)
    return _interpret_cert_server_response(resp, expected_public_key_spki=expected_public_key_spki)


def _fetch_issued_sync(
    config: AdcsRpcConfig,
    request_id: str,
    *,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    clean_id = (request_id or "").strip()
    if not _REQ_ID_STRICT_RE.fullmatch(clean_id):
        raise AdcsRpcError("Invalid CA request ID.", code="protocol_error")
    req_num = int(clean_id)
    if req_num <= 0 or req_num > 0xFFFFFFFF:
        raise AdcsRpcError("Invalid CA request ID.", code="protocol_error")

    authority = _resolve_ca_name_sync(config)
    req_stub = encode_cert_server_request(
        authority=authority,
        request_id=req_num,
        csr_der=b"",
        template=None,
        flags=0,
    )

    pipe = _SmbNamedPipeTransport(config)
    pipe.connect()
    try:
        rpc = _DceRpcClient(
            pipe,
            host=config.host,
            username=config.username,
            password=config.password,
            require_privacy=True,
        )
        rpc.bind()
        resp_stub = rpc.call(0, req_stub)
    finally:
        pipe.close()

    resp = decode_cert_server_response(resp_stub)
    return _interpret_cert_server_response(resp, expected_public_key_spki=expected_public_key_spki)


async def test_connection(config: AdcsRpcConfig) -> DiscoveryResult:
    """Discover AD CS over AD LDAP and probe \\pipe\\cert ICertPassage RPC reachability."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_test_connection_sync, config),
            timeout=config.timeout_seconds * 2.5,
        )
    except TimeoutError:
        raise AdcsRpcError(
            f"AD CS discovery/probe timed out after {config.timeout_seconds:g}s.",
            code="timeout",
        ) from None


async def submit_csr(
    config: AdcsRpcConfig,
    csr_pem: str,
    *,
    template: str | None = None,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    """Submit a PEM CSR via MS-ICPR CertServerRequest and return issued cert chain or pending ReqID."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(
                _submit_csr_sync,
                config,
                csr_pem,
                template=template,
                expected_public_key_spki=expected_public_key_spki,
            ),
            timeout=config.timeout_seconds * 2.5,
        )
    except TimeoutError:
        raise AdcsRpcError(
            f"AD CS RPC enrollment timed out after {config.timeout_seconds:g}s.",
            code="timeout",
        ) from None


async def fetch_issued(
    config: AdcsRpcConfig,
    request_id: str,
    *,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    """Poll/fetch a previously submitted pending request via MS-ICPR CertServerRequest."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(
                _fetch_issued_sync,
                config,
                request_id,
                expected_public_key_spki=expected_public_key_spki,
            ),
            timeout=config.timeout_seconds * 2.5,
        )
    except TimeoutError:
        raise AdcsRpcError(
            f"AD CS RPC enrollment check timed out after {config.timeout_seconds:g}s.",
            code="timeout",
        ) from None
