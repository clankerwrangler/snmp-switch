"""X.509 client CSR generation and signed certificate import helpers."""
from __future__ import annotations

import base64
import functools
import re
from dataclasses import dataclass
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KeyType = Literal["rsa2048", "rsa3072", "ec256"]

# Microsoft User Principal Name (szOID_NT_PRINCIPAL_NAME) for Windows AD CS / NPS / EAP-TLS.
UPN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")

MAX_CERTIFICATE_BYTES = 262144
MAX_DNS_SANS = 32
MAX_URI_SANS = 16

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")


@dataclass(frozen=True)
class CsrParameters:
    common_name: str
    key_type: KeyType = "rsa2048"
    dns_names: tuple[str, ...] = ()
    uri_sans: tuple[str, ...] = ()
    upn: str | None = None
    email: str | None = None
    organization: str | None = None
    organizational_unit: str | None = None
    country: str | None = None
    subject_dn: str | None = None


@dataclass(frozen=True)
class GeneratedCsr:
    private_key_pem: str
    csr_pem: str
    subject: str
    key_type: KeyType


def _no_control_chars(value: str, field_name: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} cannot contain control characters")
    return value


def normalize_subject_text(value: str | None, field_name: str, *, required: bool = False, max_length: int = 64) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{field_name} is required")
        return None
    cleaned = value.strip()
    if not cleaned:
        if required:
            raise ValueError(f"{field_name} is required")
        return None
    _no_control_chars(cleaned, field_name)
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} must be at most {max_length} characters")
    return cleaned


def normalize_country(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not _COUNTRY_RE.fullmatch(cleaned):
        raise ValueError("Country (C) must be a 2-letter ISO code")
    return cleaned.upper()


def normalize_dns_names(value: list[str] | str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        raw_items = re.split(r"[\s,;]+", value.strip()) if value.strip() else []
    else:
        raw_items = list(value)
    result: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        cleaned = item.strip().rstrip(".")
        if not cleaned:
            continue
        _no_control_chars(cleaned, "DNS SAN")
        try:
            ascii_name = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError(f"Invalid DNS SAN: {cleaned}") from None
        if not ascii_name or len(ascii_name) > 253:
            raise ValueError(f"Invalid DNS SAN: {cleaned}")
        labels = ascii_name.split(".")
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
            raise ValueError(f"Invalid DNS SAN: {cleaned}")
        if ascii_name not in seen:
            seen.add(ascii_name)
            result.append(ascii_name)
    if len(result) > MAX_DNS_SANS:
        raise ValueError(f"At most {MAX_DNS_SANS} DNS SAN entries are supported")
    return tuple(result)


def normalize_upn(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    _no_control_chars(cleaned, "UPN")
    if len(cleaned) > 256 or any(ch.isspace() for ch in cleaned):
        raise ValueError("UPN must be a valid user@domain or host$@domain value without whitespace")
    parts = cleaned.split("@")
    if len(parts) != 2 or not parts[0] or not parts[1] or parts[1].startswith(".") or parts[1].endswith("."):
        raise ValueError("UPN must be in user@domain or host$@domain format")
    return cleaned


def normalize_email(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    _no_control_chars(cleaned, "Email SAN")
    if len(cleaned) > 254 or any(ch.isspace() for ch in cleaned):
        raise ValueError("Enter a valid email address for Email SAN")
    parts = cleaned.split("@")
    if len(parts) != 2 or not parts[0] or not parts[1] or "." not in parts[1]:
        raise ValueError("Enter a valid email address for Email SAN")
    try:
        x509.RFC822Name(cleaned)
    except ValueError:
        raise ValueError("Enter a valid email address for Email SAN") from None
    return cleaned


def normalize_subject_dn(value: str | None) -> str | None:
    """Validate and canonicalize an optional RFC 4514 X.509 Subject Distinguished Name."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    _no_control_chars(cleaned, "Subject DN")
    if len(cleaned) > 512:
        raise ValueError("Subject DN must be at most 512 characters")
    try:
        parsed = x509.Name.from_rfc4514_string(cleaned)
    except ValueError:
        raise ValueError(
            "Subject DN must be a valid RFC 4514 Distinguished Name (e.g. CN=user,CN=Users,DC=corp,DC=example)"
        ) from None
    if not parsed.rdns:
        raise ValueError("Subject DN must contain at least one RDN")
    return parsed.rfc4514_string()


def normalize_uri_sans(value: list[str] | str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        raw_items = [value] if value.strip() else []
    else:
        raw_items = list(value)
    result: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        cleaned = item.strip()
        if not cleaned:
            continue
        _no_control_chars(cleaned, "URI SAN")
        if len(cleaned) > 512 or any(ch.isspace() for ch in cleaned) or ":" not in cleaned:
            raise ValueError(f"Invalid URI SAN: {cleaned}")
        try:
            x509.UniformResourceIdentifier(cleaned)
        except ValueError:
            raise ValueError(f"Invalid URI SAN: {cleaned}") from None
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    if len(result) > MAX_URI_SANS:
        raise ValueError(f"At most {MAX_URI_SANS} URI SAN entries are supported")
    return tuple(result)


def validate_csr_parameters(
    *,
    common_name: str = "",
    key_type: KeyType = "rsa2048",
    dns_names: list[str] | str | None = None,
    uri_sans: list[str] | str | None = None,
    upn: str | None = None,
    email: str | None = None,
    organization: str | None = None,
    organizational_unit: str | None = None,
    country: str | None = None,
    subject_dn: str | None = None,
) -> CsrParameters:
    if key_type not in ("rsa2048", "rsa3072", "ec256"):
        raise ValueError("Key type must be rsa2048, rsa3072, or ec256")
    dn = normalize_subject_dn(subject_dn)
    cn = normalize_subject_text(common_name, "Common Name (CN)", required=False, max_length=64)
    if cn is None and dn is not None:
        parsed_dn = x509.Name.from_rfc4514_string(dn)
        cns = [
            str(attr.value).strip()
            for attr in parsed_dn.get_attributes_for_oid(NameOID.COMMON_NAME)
            if str(attr.value).strip()
        ]
        if cns:
            cn = normalize_subject_text(cns[-1], "Common Name (CN)", required=True, max_length=64)
    if cn is None:
        raise ValueError("Common Name (CN) is required")
    return CsrParameters(
        common_name=cn,
        key_type=key_type,
        dns_names=normalize_dns_names(dns_names),
        uri_sans=normalize_uri_sans(uri_sans),
        upn=normalize_upn(upn),
        email=normalize_email(email),
        organization=normalize_subject_text(organization, "Organization (O)", max_length=64),
        organizational_unit=normalize_subject_text(organizational_unit, "Organizational Unit (OU)", max_length=64),
        country=normalize_country(country),
        subject_dn=dn,
    )


def der_encode_utf8_string(value: str) -> bytes:
    """Encode a Python str as an ASN.1 DER UTF8String (UNIVERSAL tag 0x0C)."""
    raw = value.encode("utf-8")
    length = len(raw)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        n = (length.bit_length() + 7) // 8
        len_bytes = bytes([0x80 | n]) + length.to_bytes(n, "big")
    return b"\x0c" + len_bytes + raw


def der_decode_utf8_string(data: bytes) -> str:
    """Decode an ASN.1 DER UTF8String payload back into a Python str."""
    if len(data) < 2 or data[0] != 0x0C:
        raise ValueError("Expected ASN.1 DER UTF8String tag 0x0C")
    first_len = data[1]
    if first_len < 0x80:
        length = first_len
        offset = 2
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or len(data) < 2 + num_octets:
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[2 : 2 + num_octets], "big")
        offset = 2 + num_octets
    if len(data) != offset + length:
        raise ValueError("DER UTF8String length mismatch")
    return data[offset:].decode("utf-8")


def generate_csr(params: CsrParameters) -> GeneratedCsr:
    """Generate a private key and SHA-256 signed X.509 client-auth CSR (CPU-bound; run via asyncio.to_thread)."""
    if params.key_type == "rsa2048":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif params.key_type == "rsa3072":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    elif params.key_type == "ec256":
        private_key = ec.generate_private_key(ec.SECP256R1())
    else:
        raise ValueError("Unsupported key type")

    if params.subject_dn:
        subject = x509.Name.from_rfc4514_string(params.subject_dn)
    else:
        name_attrs: list[x509.NameAttribute] = []
        if params.country:
            name_attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, params.country))
        if params.organization:
            name_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, params.organization))
        if params.organizational_unit:
            name_attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, params.organizational_unit))
        name_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, params.common_name))
        subject = x509.Name(name_attrs)

    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=(params.key_type != "ec256"),
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
        critical=False,
    )

    san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in params.dns_names]
    if params.upn:
        san_entries.append(x509.OtherName(UPN_OID, der_encode_utf8_string(params.upn)))
    if params.email:
        san_entries.append(x509.RFC822Name(params.email))
    for uri in params.uri_sans:
        san_entries.append(x509.UniformResourceIdentifier(uri))
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    csr = builder.sign(private_key, hashes.SHA256())

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return GeneratedCsr(
        private_key_pem=private_key_pem,
        csr_pem=csr_pem,
        subject=csr.subject.rfc4514_string(),
        key_type=params.key_type,
    )


def public_key_spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _is_ca_cert(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _dedupe_certificates(certs: list[x509.Certificate]) -> list[x509.Certificate]:
    seen: set[bytes] = set()
    unique: list[x509.Certificate] = []
    for cert in certs:
        der = cert.public_bytes(serialization.Encoding.DER)
        if der not in seen:
            seen.add(der)
            unique.append(cert)
    return unique


def _order_ca_chain(
    ca_certs: list[x509.Certificate],
    *,
    leaf_issuer: x509.Name | None = None,
) -> list[x509.Certificate]:
    """Order CA certificates from issuing CA upward toward the self-signed root."""
    remaining = _dedupe_certificates(ca_certs)
    if len(remaining) <= 1:
        return remaining

    ordered: list[x509.Certificate] = []
    if leaf_issuer is not None:
        current_issuer: x509.Name | None = leaf_issuer
    else:
        # When ordering a CA-only chain, start with a non-root CA whose subject is not another CA's issuer.
        issuers = {c.issuer for c in remaining if c.issuer != c.subject}
        start = next((c for c in remaining if c.subject != c.issuer and c.subject not in issuers), None)
        if start is None:
            start = next((c for c in remaining if c.subject != c.issuer), remaining[0])
        ordered.append(start)
        remaining.remove(start)
        current_issuer = start.issuer if start.issuer != start.subject else None

    while current_issuer is not None and remaining:
        match = next((c for c in remaining if c.subject == current_issuer), None)
        if match is None:
            break
        ordered.append(match)
        remaining.remove(match)
        current_issuer = match.issuer if match.issuer != match.subject else None

    # Append any remaining independent roots/intermediates in original order.
    ordered.extend(remaining)
    return ordered


def order_certificate_chain(
    certs: list[x509.Certificate],
    *,
    expected_public_key_spki: bytes | None = None,
) -> list[x509.Certificate]:
    """Place the leaf certificate first (matching expected SPKI if supplied) and order CA certs upward."""
    unique = _dedupe_certificates(certs)
    if len(unique) <= 1:
        return unique

    leaf: x509.Certificate | None = None
    if expected_public_key_spki is not None:
        leaf = next(
            (c for c in unique if public_key_spki(c.public_key()) == expected_public_key_spki),
            None,
        )
    if leaf is None:
        non_ca = [c for c in unique if not _is_ca_cert(c)]
        if non_ca:
            leaf = non_ca[0]

    if leaf is None:
        return _order_ca_chain(unique)

    others = [c for c in unique if c != leaf]
    non_ca_others = [c for c in others if not _is_ca_cert(c)]
    ca_others = [c for c in others if _is_ca_cert(c)]
    return [leaf, *non_ca_others, *_order_ca_chain(ca_others, leaf_issuer=leaf.issuer)]


def _load_certificates_from_bytes(raw: bytes) -> list[x509.Certificate]:
    if not raw or len(raw) > MAX_CERTIFICATE_BYTES:
        raise ValueError("Certificate file must be 1 byte to 256 KiB")
    if b"-----BEGIN PKCS7-----" in raw:
        try:
            certs = pkcs7.load_pem_pkcs7_certificates(raw)
        except Exception:
            raise ValueError("Invalid PEM PKCS#7 certificate bundle") from None
        if not certs:
            raise ValueError("No X.509 certificate found in PKCS#7 bundle")
        return certs
    if b"-----BEGIN CERTIFICATE-----" in raw:
        try:
            return x509.load_pem_x509_certificates(raw)
        except Exception:
            raise ValueError("Invalid PEM certificate or chain") from None
    try:
        return [x509.load_der_x509_certificate(raw)]
    except Exception:
        pass
    try:
        certs = pkcs7.load_der_pkcs7_certificates(raw)
    except Exception:
        raise ValueError("Invalid DER, PEM, or PKCS#7 X.509 certificate") from None
    if not certs:
        raise ValueError("No X.509 certificate found in PKCS#7 bundle")
    return certs


def parse_signed_certificate_bundle(
    *,
    certificate: str | None = None,
    certificate_der: str | None = None,
    expected_public_key_spki: bytes | None = None,
) -> tuple[str, list[x509.Certificate]]:
    """Parse PEM text (X.509/PKCS#7) or base64-encoded DER/PEM/PKCS#7 file into canonical leaf-first PEM + certs."""
    has_pem = bool(certificate and certificate.strip())
    has_der = bool(certificate_der and certificate_der.strip())
    if has_pem == has_der:
        raise ValueError("Supply either a PEM certificate or an uploaded DER/PEM/PKCS#7 certificate file")

    if has_pem:
        assert certificate is not None
        raw = certificate.encode("utf-8")
        if len(raw) > MAX_CERTIFICATE_BYTES:
            raise ValueError("Certificate exceeds the 256 KiB limit")
        if b"-----BEGIN PKCS7-----" in raw:
            try:
                certs = pkcs7.load_pem_pkcs7_certificates(raw)
            except Exception:
                raise ValueError("Invalid PEM PKCS#7 certificate bundle") from None
        else:
            try:
                certs = x509.load_pem_x509_certificates(raw)
            except Exception:
                raise ValueError("Invalid PEM certificate or chain") from None
    else:
        assert certificate_der is not None
        compact = re.sub(r"\s+", "", certificate_der)
        try:
            raw = base64.b64decode(compact, validate=True)
        except Exception:
            raise ValueError("Invalid base64 certificate data") from None
        certs = _load_certificates_from_bytes(raw)

    if not certs:
        raise ValueError("No X.509 certificate found in input")

    ordered = order_certificate_chain(certs, expected_public_key_spki=expected_public_key_spki)

    for chain_cert in ordered[1:]:
        if not _is_ca_cert(chain_cert):
            raise ValueError("Chain certificates after the leaf must be CA certificates")

    normalized_pem = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in ordered)
    if len(normalized_pem.encode("utf-8")) > MAX_CERTIFICATE_BYTES:
        raise ValueError("Normalized certificate chain exceeds the 256 KiB limit")
    return normalized_pem, ordered


def parse_ca_certificate_bundle(raw: bytes) -> tuple[str, list[x509.Certificate]]:
    """Parse PEM/DER X.509 or PKCS#7 CA certificate chain into canonical PEM + ordered CA certs."""
    certs = _load_certificates_from_bytes(raw)
    if not certs:
        raise ValueError("No CA certificate found in response")
    if any(not _is_ca_cert(c) for c in certs):
        raise ValueError("CA bundle contains a non-CA certificate")
    ordered = _order_ca_chain(certs)
    normalized_pem = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in ordered)
    if len(normalized_pem.encode("utf-8")) > MAX_CERTIFICATE_BYTES:
        raise ValueError("CA certificate bundle exceeds the 256 KiB limit")
    return normalized_pem, ordered


def certificate_summary(cert: x509.Certificate, chain_length: int = 1) -> dict:
    """Return a concise, secret-free metadata summary of an X.509 certificate."""
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256())),
        "chain_length": chain_length,
    }


def private_key_spki(private_key_pem: str, key_password: str | None = None) -> bytes:
    key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        key_password.encode("utf-8") if key_password else None,
    )
    return public_key_spki(key.public_key())


def verify_certificate_matches_key(
    leaf_cert: x509.Certificate,
    private_key_pem: str,
    key_password: str | None = None,
) -> bool:
    return private_key_spki(private_key_pem, key_password) == public_key_spki(leaf_cert.public_key())


def _subjects_equal_ci(a: x509.Name, b: x509.Name) -> bool:
    if len(a.rdns) != len(b.rdns):
        return False
    for ra, rb in zip(a.rdns, b.rdns):
        la = sorted((attr.oid, str(attr.value).strip().lower()) for attr in ra)
        lb = sorted((attr.oid, str(attr.value).strip().lower()) for attr in rb)
        if la != lb:
            return False
    return True


def _leaf_cn(name: x509.Name) -> str | None:
    # X.509 stores RDNs root-to-leaf (e.g. DC=example, DC=corp, CN=Users, CN=alice),
    # so the leaf Common Name is the LAST CN attribute, not the first.
    cns = [
        str(attr.value).strip()
        for attr in name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if str(attr.value).strip()
    ]
    return cns[-1] if cns else None


def adcs_subject_override_warning(
    *,
    issued_cert: x509.Certificate,
    csr_pem: str | None = None,
    requested_subject: str | None = None,
    enrolling_as_override: bool = False,
) -> str | None:
    """Return an actionable warning if AD CS issued a certificate with a different CN than requested."""
    if enrolling_as_override:
        return None
    requested_name: x509.Name | None = None
    if csr_pem:
        try:
            requested_name = x509.load_pem_x509_csr(csr_pem.encode("utf-8")).subject
        except Exception:
            requested_name = None
    if requested_name is None and requested_subject:
        try:
            parsed = x509.Name.from_rfc4514_string(requested_subject)
            if parsed.rdns:
                requested_name = parsed
        except ValueError:
            requested_name = None

    if requested_name is not None and _subjects_equal_ci(issued_cert.subject, requested_name):
        return None

    requested_cn = _leaf_cn(requested_name) if requested_name is not None else None
    if not requested_cn and requested_subject:
        m = re.search(r"(?:^|,\s*)CN=([^,]+)", requested_subject, re.IGNORECASE)
        if m:
            requested_cn = m.group(1).strip() or None
    if not requested_cn:
        return None

    issued_cn = _leaf_cn(issued_cert.subject) or ""
    if issued_cn.lower() == requested_cn.lower():
        return None
    issued_display = (
        f"CN={issued_cn}"
        if issued_cn
        else (issued_cert.subject.rfc4514_string() or "(empty subject)")
    )
    return (
        f"AD CS issued '{issued_display}' instead of requested 'CN={requested_cn}'. "
        "This template likely uses 'Build from this Active Directory information' instead of "
        "'Supply in the request' under Subject Name in Certificate Templates (certtmpl.msc)."
    )


@functools.lru_cache(maxsize=512)
def suggested_eap_identity(certificate_pem: str | None, csr_pem: str | None = None) -> str | None:
    """Derive a default EAP identity from an issued leaf client certificate (or pending CSR).

    Priority:
      1. Microsoft UPN SAN (1.3.6.1.4.1.311.20.2.3) -> e.g. alice@corp.example
      2. RFC822 Email SAN -> e.g. alice@corp.example
      3. DNSName SAN -> host/<dns> (preserving an existing host/ prefix)
      4. Leaf Subject CN (cns[-1] in root-to-leaf RDN order)
    """
    obj = None
    if certificate_pem:
        try:
            obj = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
        except Exception:
            obj = None
    if obj is None and csr_pem:
        try:
            obj = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        except Exception:
            obj = None
    if obj is None:
        return None
    try:
        san = obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        for other in san.get_values_for_type(x509.OtherName):
            if other.type_id == UPN_OID:
                try:
                    upn = der_decode_utf8_string(other.value).strip()
                    if upn:
                        return upn
                except ValueError:
                    continue
        for email in san.get_values_for_type(x509.RFC822Name):
            cleaned = email.strip()
            if cleaned:
                return cleaned
        for dns in san.get_values_for_type(x509.DNSName):
            cleaned = dns.strip()
            if cleaned:
                return cleaned if cleaned.lower().startswith("host/") else f"host/{cleaned}"
    leaf = _leaf_cn(obj.subject)
    return leaf or None
