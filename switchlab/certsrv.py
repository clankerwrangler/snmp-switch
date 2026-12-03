"""Windows AD CS Web Enrollment (/certsrv) protocol client."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from html.parser import HTMLParser
import re
import ssl
from typing import Literal
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
import httpx
import spnego
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import NegotiateOptions, SpnegoError

from .csr import (
    MAX_CERTIFICATE_BYTES,
    certificate_summary,
    parse_ca_certificate_bundle,
    parse_signed_certificate_bundle,
    public_key_spki,
)

MAX_RESPONSE_BYTES = 1024 * 1024

_ADCS_PAGE_SUFFIXES = (
    "/certfnsh.asp",
    "/certrqxt.asp",
    "/certrqus.asp",
    "/certrqma.asp",
    "/certrqad.asp",
    "/certcarc.asp",
    "/certckpn.asp",
    "/certnew.cer",
    "/certnew.p7b",
    "/default.asp",
)

_HRESULT_MESSAGES: dict[str, str] = {
    "0x80094800": (
        "The requested certificate template is not supported by this CA (0x80094800). "
        "Verify the template name or run Test & Discover to list available templates."
    ),
    "0x80094801": (
        "The certificate request did not specify a valid certificate template (0x80094801)."
    ),
    "0x80094012": (
        "Enrollment permissions denied for the requested certificate template (0x80094012). "
        "Grant Enroll permission on the template to the configured account."
    ),
    "0x8009400f": "The certificate request was denied by the CA policy module (0x8009400f).",
    "0x80094011": "The certificate request was denied by a CA administrator (0x80094011).",
    "0x80094812": (
        "The certificate template requires or disallows a caller-supplied subject (0x80094812). "
        "Check the template's 'Supply in the request' setting."
    ),
    "0x80094813": (
        "The certificate template does not allow the subject or SAN specified in the CSR (0x80094813)."
    ),
    "0x80094004": "The certificate request contains an invalid or malformed CSR (0x80094004).",
    "0x80070005": "Access denied by the CA (0x80070005). Verify enrollment permissions for the configured account.",
    "0x800706ba": (
        "The AD CS RPC service is unavailable (0x800706ba). "
        "Verify that Active Directory Certificate Services (CertSvc) is running."
    ),
}

_ISSUED_LINK_RE = re.compile(
    r"""certnew\.(?:p7b|cer)\?[^"'<>\s]*?\bReqID=(\d+)""",
    re.IGNORECASE,
)
_DISPOSITION_RE = re.compile(r"""\bnDisposition\s*=\s*(\d+)\b""", re.IGNORECASE)
_HRESULT_RE = re.compile(r"""\b(0x800[0-9a-fA-F]{5})\b""")
_REQID_PARAM_RE = re.compile(r"""\bReqID=(\d+)\b""", re.IGNORECASE)
_REQID_JS_RE = re.compile(r"""\b(?:nReqId|sReqId|ReqId)\s*=\s*["']?(\d+)["']?""", re.IGNORECASE)
_ADD_REQUEST_RE = re.compile(r"""\bAddRequest\s*\(\s*["']?(\d+)["']?""", re.IGNORECASE)
_REQID_INPUT_NAME_FIRST_RE = re.compile(
    r"""<input\b[^>]*\bname\s*=\s*["']?ReqID["']?[^>]*\bvalue\s*=\s*["']?(\d+)["']?""",
    re.IGNORECASE,
)
_REQID_INPUT_VAL_FIRST_RE = re.compile(
    r"""<input\b[^>]*\bvalue\s*=\s*["']?(\d+)["']?[^>]*\bname\s*=\s*["']?ReqID["']?""",
    re.IGNORECASE,
)
_LOC_REQID_RE = re.compile(
    r"""\bid\s*=\s*["']?locInfoReqID["']?[^>]*>(.*?)(?:</p>|</div>|</span>|<br|\n)""",
    re.IGNORECASE | re.DOTALL,
)
_RENEWAL_PARAM_RE = re.compile(r"""\bRenewal=(\d+)\b""", re.IGNORECASE)
_REQ_ID_STRICT_RE = re.compile(r"^\d{1,18}$")


class CertSrvError(Exception):
    """Structured, secret-free error returned from AD CS Web Enrollment operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "protocol_error",
        hresult: str | None = None,
        status_code: int | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.hresult = hresult
        self.status_code = status_code


@dataclass(frozen=True)
class CertSrvConfig:
    url: str
    auth_mode: Literal["ntlm", "basic"]
    username: str
    password: str = field(repr=False)
    tls_verify: Literal["system", "trust_bundle", "insecure"] = "system"
    tls_trust_pem: str | None = field(default=None, repr=False)
    timeout_seconds: float = 15.0


@dataclass(frozen=True)
class DiscoveredTemplate:
    id: str
    name: str
    display_name: str


@dataclass(frozen=True)
class DiscoveryResult:
    ca_type: Literal["enterprise", "standalone"]
    templates: list[DiscoveredTemplate]
    ca_certificate_pem: str | None = field(default=None, repr=False)
    ca_certificate_summary: dict | None = None


@dataclass(frozen=True)
class EnrollmentOutcome:
    status: Literal["issued", "pending_approval"]
    request_id: str | None
    certificate_pem: str | None = field(default=None, repr=False)
    chain_length: int = 0
    subject: str | None = None


def normalize_certsrv_url(value: str) -> str:
    """Validate and normalize an AD CS /certsrv base URL."""
    if not isinstance(value, str):
        raise ValueError("CA URL must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("CA URL is required")
    if len(cleaned) > 512:
        raise ValueError("CA URL must be at most 512 characters")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("CA URL cannot contain spaces or control characters")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("CA URL must use http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Do not include credentials in the CA URL; use Username and Password fields")
    if not parsed.hostname:
        raise ValueError("CA URL must include a hostname or IP address")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("CA URL contains an invalid port") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("CA URL port must be 1–65535")
    if parsed.query or parsed.fragment:
        raise ValueError("CA URL cannot contain query parameters or fragments")

    path = parsed.path.rstrip("/")
    lower_path = path.lower()
    for suffix in _ADCS_PAGE_SUFFIXES:
        if lower_path.endswith(suffix):
            path = path[: len(path) - len(suffix)].rstrip("/")
            break
    if not path:
        path = "/certsrv"

    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    return f"{scheme}://{netloc}{path}"


def normalize_template_name(value: str | None) -> str | None:
    """Validate an optional AD CS certificate template name or OID."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > 128:
        raise ValueError("Certificate template name must be at most 128 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Certificate template name cannot contain control characters")
    if ":" in cleaned:
        raise ValueError("Certificate template name cannot contain ':'")
    return cleaned


_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _parse_www_authenticate_schemes(headers: list[str]) -> dict[str, str | None]:
    """Parse WWW-Authenticate header lines into lowercase scheme -> optional base64 token."""
    schemes: dict[str, str | None] = {}
    for raw_line in headers:
        # Handle comma-separated scheme lists like "Negotiate, NTLM" as well as
        # "NTLM TlRMTV...==" or 'Basic realm="certsrv"'.
        for part in raw_line.split(","):
            segment = part.strip()
            if not segment:
                continue
            pieces = segment.split(None, 1)
            scheme = pieces[0].lower()
            if "=" in scheme:
                # Continuation parameter of a previous scheme (e.g. charset="UTF-8").
                continue
            token = pieces[1].strip() if len(pieces) > 1 else None
            if token and _B64_TOKEN_RE.fullmatch(token):
                schemes[scheme] = token
            else:
                schemes.setdefault(scheme, None)
    return schemes


def _channel_bindings_from_response(response: httpx.Response) -> GssChannelBindings | None:
    """Build RFC 5929 tls-server-end-point channel bindings from the active TLS peer cert."""
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    ssl_obj = stream.get_extra_info("ssl_object")
    if ssl_obj is None:
        return None
    try:
        der_cert = ssl_obj.getpeercert(binary_form=True)
    except Exception:
        return None
    if not der_cert:
        return None
    cert = x509.load_der_x509_certificate(der_cert)
    sig_alg = cert.signature_hash_algorithm
    if sig_alg is None or sig_alg.name.lower() in ("md5", "sha1"):
        digest_alg: hashes.HashAlgorithm = hashes.SHA256()
    else:
        digest_alg = sig_alg
    digest = hashes.Hash(digest_alg)
    digest.update(der_cert)
    return GssChannelBindings(application_data=b"tls-server-end-point:" + digest.finalize())


class _BasicAuth(httpx.Auth):
    def __init__(self, username: str, password: str):
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._header = f"Basic {token}"

    def auth_flow(self, request: httpx.Request):
        request.headers["Authorization"] = self._header
        yield request


class _NtlmAuth(httpx.Auth):
    """Connection-oriented NTLMv2 (+ RFC 5929 CBT over HTTPS) authenticator for httpx."""

    requires_request_body = True
    requires_response_body = True

    def __init__(self, username: str, password: str):
        self._username = username
        self._password = password
        self.advertised_schemes: list[str] = []

    def auth_flow(self, request: httpx.Request):
        request.headers.pop("Authorization", None)
        response = yield request
        if response.status_code != 401:
            return

        schemes = _parse_www_authenticate_schemes(response.headers.get_list("www-authenticate"))
        self.advertised_schemes = sorted(schemes.keys())
        if "ntlm" in schemes:
            wire_scheme = "NTLM"
            protocol = "ntlm"
            options = NegotiateOptions.none
        elif "negotiate" in schemes:
            wire_scheme = "Negotiate"
            protocol = "negotiate"
            options = NegotiateOptions.use_ntlm
        else:
            return

        cbt = _channel_bindings_from_response(response)
        host = request.url.host or "unspecified"
        try:
            ctx = spnego.client(
                username=self._username,
                password=self._password,
                hostname=host,
                service="HTTP",
                protocol=protocol,
                channel_bindings=cbt,
                options=options,
            )
            type1_bytes = ctx.step()
        except SpnegoError as exc:
            raise CertSrvError(
                f"NTLM authentication initialization failed: {exc}",
                code="auth_failed",
                status_code=401,
            ) from None

        if not type1_bytes:
            return

        # Step 1: Send Type 1 Negotiate token (empty body on POST per standard IIS NTLM practice).
        type1_headers = request.headers.copy()
        type1_headers["Authorization"] = f"{wire_scheme} {base64.b64encode(type1_bytes).decode('ascii')}"
        if request.method.upper() in ("POST", "PUT", "PATCH"):
            type1_headers["Content-Length"] = "0"
            type1_request = httpx.Request(
                method=request.method,
                url=request.url,
                headers=type1_headers,
                content=b"",
                extensions=dict(request.extensions),
            )
        else:
            type1_request = httpx.Request(
                method=request.method,
                url=request.url,
                headers=type1_headers,
                extensions=dict(request.extensions),
            )

        challenge_response = yield type1_request
        if challenge_response.status_code != 401:
            return

        challenge_schemes = _parse_www_authenticate_schemes(
            challenge_response.headers.get_list("www-authenticate")
        )
        type2_b64 = challenge_schemes.get(wire_scheme.lower())
        if not type2_b64:
            return

        try:
            type2_bytes = base64.b64decode(type2_b64, validate=True)
            type3_bytes = ctx.step(type2_bytes)
        except Exception as exc:
            raise CertSrvError(
                f"NTLM challenge exchange failed: {exc}",
                code="auth_failed",
                status_code=401,
            ) from None

        if not type3_bytes:
            return

        # Step 2: Send Type 3 Authenticate token with the full original request body.
        type3_headers = request.headers.copy()
        type3_headers["Authorization"] = f"{wire_scheme} {base64.b64encode(type3_bytes).decode('ascii')}"
        type3_request = httpx.Request(
            method=request.method,
            url=request.url,
            headers=type3_headers,
            content=request.content,
            extensions=dict(request.extensions),
        )
        yield type3_request


def _build_ssl_context(config: CertSrvConfig) -> ssl.SSLContext:
    if config.tls_verify == "system":
        return ssl.create_default_context()
    if config.tls_verify == "trust_bundle":
        if not config.tls_trust_pem or not config.tls_trust_pem.strip():
            raise CertSrvError(
                "Configured TLS trust bundle is missing or empty.",
                code="tls_error",
            )
        try:
            return ssl.create_default_context(cadata=config.tls_trust_pem)
        except ssl.SSLError as exc:
            raise CertSrvError(
                f"Configured TLS trust bundle could not be loaded: {exc}",
                code="tls_error",
            ) from None
    if config.tls_verify == "insecure":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    raise CertSrvError("Unsupported TLS verification mode", code="tls_error")


def _build_client(config: CertSrvConfig) -> tuple[httpx.AsyncClient, httpx.Auth]:
    ssl_ctx = _build_ssl_context(config)
    auth: httpx.Auth = (
        _NtlmAuth(config.username, config.password)
        if config.auth_mode == "ntlm"
        else _BasicAuth(config.username, config.password)
    )
    client = httpx.AsyncClient(
        auth=auth,
        verify=ssl_ctx,
        http2=False,
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
        timeout=httpx.Timeout(config.timeout_seconds),
        headers={"User-Agent": "SwitchLab/1.0"},
    )
    return client, auth


def _is_tls_exception(exc: BaseException) -> bool:
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(cur) or "SSL:" in str(cur):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


async def _send_checked(
    client: httpx.AsyncClient,
    auth: httpx.Auth,
    config: CertSrvConfig,
    method: str,
    url: str,
    *,
    data: dict[str, str] | None = None,
    allow_not_found: bool = False,
) -> httpx.Response:
    try:
        response = await client.request(method, url, data=data)
    except CertSrvError:
        raise
    except httpx.TimeoutException:
        raise CertSrvError(
            f"Timed out connecting to the CA server after {config.timeout_seconds:g}s.",
            code="timeout",
        ) from None
    except httpx.HTTPError as exc:
        if _is_tls_exception(exc):
            raise CertSrvError(
                "TLS certificate verification failed for the CA server. "
                "Import the CA trust bundle and select 'Trust bundle', or use 'Insecure' for self-signed lab servers.",
                code="tls_error",
            ) from None
        raise CertSrvError(
            "Could not connect to the CA server. Check the URL, hostname or IP, port, and network reachability.",
            code="connection_error",
        ) from None

    if len(response.content) > MAX_RESPONSE_BYTES:
        raise CertSrvError("CA server response exceeded the 1 MiB safety limit.", code="protocol_error")

    if response.status_code in (301, 302, 303, 307, 308):
        loc = response.headers.get("location", "")
        raise CertSrvError(
            f"CA server redirected to {loc or 'another URL'} (HTTP {response.status_code}). "
            "Update the CA URL to match the final scheme (e.g. https://) and /certsrv path.",
            code="protocol_error",
            status_code=response.status_code,
        )
    if response.status_code == 401:
        if isinstance(auth, _NtlmAuth) and auth.advertised_schemes and not (
            {"ntlm", "negotiate"} & set(auth.advertised_schemes)
        ):
            offered = ", ".join(s.upper() for s in auth.advertised_schemes)
            raise CertSrvError(
                f"CA server does not advertise NTLM authentication (advertised: {offered}). "
                "Switch Auth Mode to Basic or enable Windows Authentication in IIS.",
                code="auth_failed",
                status_code=401,
            )
        raise CertSrvError(
            "CA authentication failed (HTTP 401). Check username (e.g. DOMAIN\\user), password, and auth mode.",
            code="auth_failed",
            status_code=401,
        )
    if response.status_code == 403:
        raise CertSrvError(
            "CA access forbidden (HTTP 403). Check IIS HTTPS requirement (403.4) or account permissions.",
            code="forbidden",
            status_code=403,
        )
    if response.status_code == 404:
        if allow_not_found:
            return response
        raise CertSrvError(
            "AD CS Web Enrollment endpoint not found (HTTP 404). Verify the CA URL points to /certsrv.",
            code="not_found",
            status_code=404,
        )
    if response.status_code >= 500:
        raise CertSrvError(
            f"CA server returned HTTP {response.status_code}.",
            code="server_error",
            status_code=response.status_code,
        )
    if response.status_code >= 400:
        raise CertSrvError(
            f"CA server rejected request with HTTP {response.status_code}.",
            code="protocol_error",
            status_code=response.status_code,
        )
    return response


class _CertRqxtParser(HTMLParser):
    """Parse certrqxt.asp for Enterprise CA template options and AD CS form markers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_template_select = False
        self.has_cert_request_field = False
        self.has_certfnsh_action = False
        self._in_template_select = False
        self._in_option = False
        self._current_value: str | None = None
        self._current_text: list[str] = []
        self.raw_options: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "form":
            if "certfnsh.asp" in attr_map.get("action", "").lower():
                self.has_certfnsh_action = True
        elif tag_l in ("textarea", "input"):
            if attr_map.get("name", "").lower() == "certrequest":
                self.has_cert_request_field = True
        elif tag_l == "select":
            name = attr_map.get("name", "").lower()
            elem_id = attr_map.get("id", "").lower()
            if name == "lbcerttemplateid" or elem_id == "lbcerttemplateid":
                self.has_template_select = True
                self._in_template_select = True
        elif tag_l == "option" and self._in_template_select:
            self._in_option = True
            self._current_value = attr_map.get("value", "")
            self._current_text = []

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "option" and self._in_option:
            self._in_option = False
            text = "".join(self._current_text).strip()
            self.raw_options.append(((self._current_value or "").strip(), text))
            self._current_value = None
            self._current_text = []
        elif tag_l == "select" and self._in_template_select:
            self._in_template_select = False

    def handle_data(self, data: str) -> None:
        if self._in_option:
            self._current_text.append(data)


def parse_certrqxt_templates(html_text: str) -> tuple[bool, bool, list[DiscoveredTemplate]]:
    """Return (is_adcs_form, is_enterprise, templates) parsed from certrqxt.asp."""
    parser = _CertRqxtParser()
    parser.feed(html_text)
    parser.close()

    templates: list[DiscoveredTemplate] = []
    seen: set[str] = set()
    for raw_value, display_text in parser.raw_options:
        if not raw_value:
            continue
        parts = raw_value.split(";")
        if len(parts) >= 2 and parts[0].upper() in ("E", "O") and parts[1].strip():
            name = parts[1].strip()
        else:
            name = parts[0].strip()
        if not name or name in seen:
            continue
        seen.add(name)
        display_name = display_text or name
        templates.append(DiscoveredTemplate(id=name, name=name, display_name=display_name))

    is_enterprise = parser.has_template_select
    is_adcs = is_enterprise or parser.has_cert_request_field or parser.has_certfnsh_action
    return is_adcs, is_enterprise, templates


class _CertCarcParser(HTMLParser):
    """Extract CA certificate renewal indices from certcarc.asp."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_ca_select = False
        self.renewals: list[int] = []
        self.is_adcs_page = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "select" and attr_map.get("name", "").lower() in ("lbcacert", "cacert"):
            self._in_ca_select = True
            self.is_adcs_page = True
        elif tag_l == "option" and self._in_ca_select:
            val = attr_map.get("value", "").strip()
            if val.isdigit():
                self.renewals.append(int(val))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "select" and self._in_ca_select:
            self._in_ca_select = False


def parse_certcarc_latest_renewal(html_text: str) -> tuple[bool, int]:
    """Return (is_adcs_page, latest_renewal_index) from certcarc.asp."""
    parser = _CertCarcParser()
    parser.feed(html_text)
    parser.close()

    renewals = list(parser.renewals)
    for match in _RENEWAL_PARAM_RE.finditer(html_text):
        renewals.append(int(match.group(1)))
    is_adcs = parser.is_adcs_page or ("certnew." in html_text.lower() and "cacert" in html_text.lower())
    return is_adcs, max(renewals) if renewals else 0


def _extract_req_id(html_text: str) -> str | None:
    for pattern in (
        _REQID_PARAM_RE,
        _REQID_INPUT_NAME_FIRST_RE,
        _REQID_INPUT_VAL_FIRST_RE,
        _REQID_JS_RE,
        _ADD_REQUEST_RE,
    ):
        match = pattern.search(html_text)
        if match:
            return match.group(1)
    loc_match = _LOC_REQID_RE.search(html_text)
    if loc_match:
        digits = re.search(r"\b(\d+)\b", loc_match.group(1))
        if digits:
            return digits.group(1)
    return None


def _format_hresult_error(hresult: str | None, *, denied: bool = False) -> str:
    if hresult:
        key = hresult.lower()
        if key in _HRESULT_MESSAGES:
            return _HRESULT_MESSAGES[key]
        return f"AD CS rejected the certificate request ({key})."
    if denied:
        return "The certificate request was denied by the CA."
    return "AD CS returned an unexpected response while processing the certificate request."


def classify_certfnsh_response(
    html_text: str,
) -> tuple[Literal["issued", "pending_approval", "denied", "unknown"], str | None, str | None]:
    """Locale-independent classification of AD CS certfnsh.asp / certckpn.asp HTML responses.

    Returns (outcome, request_id, hresult).
    """
    issued_match = _ISSUED_LINK_RE.search(html_text)
    if issued_match:
        return "issued", issued_match.group(1), None

    disp_match = _DISPOSITION_RE.search(html_text)
    disposition = int(disp_match.group(1)) if disp_match else None
    hresult_match = _HRESULT_RE.search(html_text)
    hresult = hresult_match.group(1).lower() if hresult_match else None
    req_id = _extract_req_id(html_text)

    if disposition == 3 and req_id:
        return "issued", req_id, None

    if disposition in (0, 1, 2):
        return "denied", req_id, hresult

    lower = html_text.lower()
    has_denied_marker = (
        'id="locdenied"' in lower
        or "id=locdenied" in lower
        or "id='locdenied'" in lower
        or 'id="locfailed"' in lower
        or "id=locfailed" in lower
        or "id='locfailed'" in lower
    )
    if has_denied_marker or (hresult is not None and hresult != "0x80094002"):
        return "denied", req_id, hresult

    has_pending_marker = (
        disposition == 5
        or "certckpn.asp" in lower
        or bool(_ADD_REQUEST_RE.search(html_text))
        or 'id="locinforeqid"' in lower
        or "id=locinforeqid" in lower
        or "id='locinforeqid'" in lower
        or 'id="locpending"' in lower
        or "id=locpending" in lower
        or "id='locpending'" in lower
        or hresult == "0x80094002"
    )
    if has_pending_marker:
        return "pending_approval", req_id, None

    return "unknown", req_id, hresult


async def _fetch_ca_chain(
    client: httpx.AsyncClient,
    auth: httpx.Auth,
    config: CertSrvConfig,
    latest_renewal: int,
) -> tuple[str | None, dict | None]:
    renewal_candidates = [latest_renewal] if latest_renewal == 0 else [latest_renewal, 0]
    for renewal in renewal_candidates:
        for path in (
            f"{config.url}/certnew.p7b?ReqID=CACert&Renewal={renewal}&Enc=b64",
            f"{config.url}/certnew.cer?ReqID=CACert&Renewal={renewal}&Enc=b64",
        ):
            resp = await _send_checked(client, auth, config, "GET", path, allow_not_found=True)
            if resp.status_code == 404 or not resp.content:
                continue
            if len(resp.content) > MAX_CERTIFICATE_BYTES:
                continue
            try:
                ca_pem, ca_certs = parse_ca_certificate_bundle(resp.content)
                return ca_pem, certificate_summary(ca_certs[0], len(ca_certs))
            except ValueError:
                continue
    return None, None


async def test_connection(config: CertSrvConfig) -> DiscoveryResult:
    """Authenticate to AD CS /certsrv, discover CA type & templates, and fetch the CA trust chain."""
    client, auth = _build_client(config)
    async with client:
        rqxt = await _send_checked(
            client, auth, config, "GET", f"{config.url}/certrqxt.asp", allow_not_found=True
        )
        is_adcs = False
        is_enterprise = False
        templates: list[DiscoveredTemplate] = []
        if rqxt.status_code == 200:
            is_adcs, is_enterprise, templates = parse_certrqxt_templates(rqxt.text)

        carc = await _send_checked(
            client, auth, config, "GET", f"{config.url}/certcarc.asp", allow_not_found=True
        )
        carc_is_adcs = False
        latest_renewal = 0
        if carc.status_code == 200:
            carc_is_adcs, latest_renewal = parse_certcarc_latest_renewal(carc.text)

        if not is_adcs and not carc_is_adcs:
            default_page = await _send_checked(
                client, auth, config, "GET", f"{config.url}/default.asp", allow_not_found=True
            )
            default_lower = default_page.text.lower() if default_page.status_code == 200 else ""
            if not any(marker in default_lower for marker in ("certrqxt.asp", "certcarc.asp", "certckpn.asp", "certfnsh.asp")):
                raise CertSrvError(
                    "Connected to the server, but it does not look like an AD CS /certsrv web enrollment endpoint.",
                    code="not_found",
                )

        ca_pem, ca_summary = await _fetch_ca_chain(client, auth, config, latest_renewal)
        return DiscoveryResult(
            ca_type="enterprise" if is_enterprise else "standalone",
            templates=templates,
            ca_certificate_pem=ca_pem,
            ca_certificate_summary=ca_summary,
        )


def _try_parse_issued_bytes(
    raw: bytes,
    *,
    expected_public_key_spki: bytes | None,
) -> tuple[str, list[x509.Certificate]] | None:
    if not raw or len(raw) > MAX_CERTIFICATE_BYTES:
        return None
    # Quick skip for HTML pages returned with HTTP 200 by AD CS.
    head = raw[:512].lstrip().lower()
    if head.startswith((b"<!doctype", b"<html", b"<head", b"<body", b"<script")):
        return None
    try:
        if b"-----BEGIN PKCS7-----" in raw or b"-----BEGIN CERTIFICATE-----" in raw:
            text = raw.decode("utf-8", errors="strict")
            return parse_signed_certificate_bundle(
                certificate=text,
                expected_public_key_spki=expected_public_key_spki,
            )
        b64 = base64.b64encode(raw).decode("ascii")
        return parse_signed_certificate_bundle(
            certificate_der=b64,
            expected_public_key_spki=expected_public_key_spki,
        )
    except (ValueError, UnicodeDecodeError):
        return None


async def _download_issued_certificate(
    client: httpx.AsyncClient,
    auth: httpx.Auth,
    config: CertSrvConfig,
    request_id: str,
    *,
    expected_public_key_spki: bytes | None,
) -> tuple[str | None, list[x509.Certificate] | None, str | None]:
    """Try certnew.p7b then certnew.cer. Returns (pem, certs, fallback_html)."""
    last_html: str | None = None
    for ext in ("p7b", "cer"):
        url = f"{config.url}/certnew.{ext}?ReqID={request_id}&Enc=b64"
        resp = await _send_checked(client, auth, config, "GET", url, allow_not_found=True)
        if resp.status_code == 404 or not resp.content:
            continue
        parsed = _try_parse_issued_bytes(resp.content, expected_public_key_spki=expected_public_key_spki)
        if parsed is not None:
            pem, certs = parsed
            if expected_public_key_spki is not None and public_key_spki(certs[0].public_key()) != expected_public_key_spki:
                raise CertSrvError(
                    "Certificate returned by the CA does not match the stored private key.",
                    code="key_mismatch",
                )
            return pem, certs, None
        last_html = resp.text
    return None, None, last_html


async def submit_csr(
    config: CertSrvConfig,
    csr_pem: str,
    *,
    template: str | None = None,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    """Submit a PEM CSR to AD CS certfnsh.asp and return issued cert chain or pending ReqID."""
    clean_template = normalize_template_name(template)
    attrib_lines = []
    if clean_template:
        attrib_lines.append(f"CertificateTemplate:{clean_template}")
    attrib_lines.append("UserAgent:SwitchLab/1.0")
    form_data = {
        "Mode": "newreq",
        "CertRequest": csr_pem.strip() + "\r\n",
        "CertAttrib": "\r\n".join(attrib_lines),
        "TargetStoreFlags": "0",
        "SaveCert": "yes",
        "ThumbPrint": "",
    }

    client, auth = _build_client(config)
    async with client:
        resp = await _send_checked(
            client, auth, config, "POST", f"{config.url}/certfnsh.asp", data=form_data
        )
        outcome, req_id, hresult = classify_certfnsh_response(resp.text)

        if outcome == "issued" and req_id:
            pem, certs, _ = await _download_issued_certificate(
                client,
                auth,
                config,
                req_id,
                expected_public_key_spki=expected_public_key_spki,
            )
            if pem is None or not certs:
                raise CertSrvError(
                    f"CA reported request #{req_id} as issued, but the signed certificate could not be downloaded or parsed.",
                    code="protocol_error",
                )
            return EnrollmentOutcome(
                status="issued",
                request_id=req_id,
                certificate_pem=pem,
                chain_length=len(certs),
                subject=certs[0].subject.rfc4514_string(),
            )

        if outcome == "pending_approval":
            if not req_id:
                raise CertSrvError(
                    "CA placed the request in pending approval, but no ReqID was found in the response.",
                    code="protocol_error",
                )
            return EnrollmentOutcome(status="pending_approval", request_id=req_id)

        if outcome == "denied":
            code = "template_error" if hresult in ("0x80094800", "0x80094801", "0x80094812", "0x80094813") else "denied"
            raise CertSrvError(_format_hresult_error(hresult, denied=True), code=code, hresult=hresult)

        raise CertSrvError(_format_hresult_error(hresult), code="protocol_error", hresult=hresult)


async def fetch_issued_certificate(
    config: CertSrvConfig,
    request_id: str,
    *,
    expected_public_key_spki: bytes | None = None,
) -> EnrollmentOutcome:
    """Check a pending AD CS request by ReqID and download the signed chain once approved."""
    req_id = str(request_id).strip()
    if not _REQ_ID_STRICT_RE.fullmatch(req_id):
        raise CertSrvError("Invalid AD CS request ID.", code="protocol_error")

    client, auth = _build_client(config)
    async with client:
        pem, certs, fallback_html = await _download_issued_certificate(
            client,
            auth,
            config,
            req_id,
            expected_public_key_spki=expected_public_key_spki,
        )
        if pem is not None and certs:
            return EnrollmentOutcome(
                status="issued",
                request_id=req_id,
                certificate_pem=pem,
                chain_length=len(certs),
                subject=certs[0].subject.rfc4514_string(),
            )

        # Query certfnsh.asp?Mode=chkpnd&ReqID=<id> to distinguish still-pending vs denied vs issued.
        chk_resp = await _send_checked(
            client,
            auth,
            config,
            "GET",
            f"{config.url}/certfnsh.asp?Mode=chkpnd&ReqID={req_id}",
            allow_not_found=True,
        )
        html_to_inspect = chk_resp.text if chk_resp.status_code == 200 and chk_resp.text else (fallback_html or "")
        outcome, parsed_req_id, hresult = classify_certfnsh_response(html_to_inspect)

        if outcome == "issued":
            target_id = parsed_req_id or req_id
            pem2, certs2, _ = await _download_issued_certificate(
                client,
                auth,
                config,
                target_id,
                expected_public_key_spki=expected_public_key_spki,
            )
            if pem2 is not None and certs2:
                return EnrollmentOutcome(
                    status="issued",
                    request_id=target_id,
                    certificate_pem=pem2,
                    chain_length=len(certs2),
                    subject=certs2[0].subject.rfc4514_string(),
                )
            raise CertSrvError(
                f"CA reported request #{target_id} as issued, but the signed certificate could not be parsed.",
                code="protocol_error",
            )

        if outcome == "pending_approval":
            return EnrollmentOutcome(status="pending_approval", request_id=req_id)

        if outcome == "denied":
            raise CertSrvError(_format_hresult_error(hresult, denied=True), code="denied", hresult=hresult)

        # Fallback: also inspect fallback_html from certnew.p7b/cer if certfnsh.asp didn't classify it.
        if fallback_html and fallback_html != html_to_inspect:
            fb_outcome, _, fb_hr = classify_certfnsh_response(fallback_html)
            if fb_outcome == "pending_approval":
                return EnrollmentOutcome(status="pending_approval", request_id=req_id)
            if fb_outcome == "denied":
                raise CertSrvError(_format_hresult_error(fb_hr, denied=True), code="denied", hresult=fb_hr)

        raise CertSrvError(
            f"Could not determine status of CA request #{req_id}.",
            code="protocol_error",
            hresult=hresult,
        )
