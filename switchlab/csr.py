"""X.509 client CSR generation and signed certificate import helpers."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KeyType = Literal["rsa2048", "rsa3072", "ec256"]

# Microsoft User Principal Name (szOID_NT_PRINCIPAL_NAME) for Windows AD CS / NPS / EAP-TLS.
UPN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")

MAX_CERTIFICATE_BYTES = 262144
MAX_DNS_SANS = 32

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")


@dataclass(frozen=True)
class CsrParameters:
    common_name: str
    key_type: KeyType = "rsa2048"
    dns_names: tuple[str, ...] = ()
    upn: str | None = None
    email: str | None = None
    organization: str | None = None
    organizational_unit: str | None = None
    country: str | None = None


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


def validate_csr_parameters(
    *,
    common_name: str,
    key_type: KeyType = "rsa2048",
    dns_names: list[str] | str | None = None,
    upn: str | None = None,
    email: str | None = None,
    organization: str | None = None,
    organizational_unit: str | None = None,
    country: str | None = None,
) -> CsrParameters:
    if key_type not in ("rsa2048", "rsa3072", "ec256"):
        raise ValueError("Key type must be rsa2048, rsa3072, or ec256")
    cn = normalize_subject_text(common_name, "Common Name (CN)", required=True, max_length=64)
    assert cn is not None
    return CsrParameters(
        common_name=cn,
        key_type=key_type,
        dns_names=normalize_dns_names(dns_names),
        upn=normalize_upn(upn),
        email=normalize_email(email),
        organization=normalize_subject_text(organization, "Organization (O)", max_length=64),
        organizational_unit=normalize_subject_text(organizational_unit, "Organizational Unit (OU)", max_length=64),
        country=normalize_country(country),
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


def parse_signed_certificate_bundle(
    *,
    certificate: str | None = None,
    certificate_der: str | None = None,
) -> tuple[str, list[x509.Certificate]]:
    """Parse PEM text (leaf or chain) or base64-encoded DER/PEM file into canonical PEM + certs."""
    has_pem = bool(certificate and certificate.strip())
    has_der = bool(certificate_der and certificate_der.strip())
    if has_pem == has_der:
        raise ValueError("Supply either a PEM certificate or an uploaded DER/PEM certificate file")

    if has_pem:
        assert certificate is not None
        raw = certificate.encode("utf-8")
        if len(raw) > MAX_CERTIFICATE_BYTES:
            raise ValueError("Certificate exceeds the 256 KiB limit")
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
        if not raw or len(raw) > MAX_CERTIFICATE_BYTES:
            raise ValueError("Certificate file must be 1 byte to 256 KiB")
        if b"-----BEGIN CERTIFICATE-----" in raw:
            try:
                certs = x509.load_pem_x509_certificates(raw)
            except Exception:
                raise ValueError("Invalid PEM certificate or chain") from None
        else:
            try:
                certs = [x509.load_der_x509_certificate(raw)]
            except Exception:
                raise ValueError("Invalid DER or PEM X.509 certificate") from None

    if not certs:
        raise ValueError("No X.509 certificate found in input")

    for chain_cert in certs[1:]:
        try:
            is_ca = chain_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca:
            raise ValueError("Chain certificates after the leaf must be CA certificates")

    normalized_pem = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certs)
    if len(normalized_pem.encode("utf-8")) > MAX_CERTIFICATE_BYTES:
        raise ValueError("Normalized certificate chain exceeds the 256 KiB limit")
    return normalized_pem, certs


def verify_certificate_matches_key(
    leaf_cert: x509.Certificate,
    private_key_pem: str,
    key_password: str | None = None,
) -> bool:
    key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        key_password.encode("utf-8") if key_password else None,
    )
    return public_key_spki(key.public_key()) == public_key_spki(leaf_cert.public_key())
