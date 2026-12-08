from __future__ import annotations

import copy
import ipaddress
import math
import re
import secrets
import uuid
from typing import Annotated, Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from pysnmp.proto.rfc1902 import ObjectIdentifier

from .adcs_rpc import normalize_adcs_rpc_url, normalize_ca_name, normalize_ldap_host_input
from .certsrv import extract_certsrv_scheme, normalize_certsrv_url, normalize_template_name


def configuration_error(message):
    """Keep the configuration validation error contract at scoped boundaries."""
    raise ValidationError.from_exception_data("Configuration", [
        {"type": "value_error", "loc": (), "input": None, "ctx": {"error": ValueError(message)}}])


def check_collection_limit(owner, field, path):
    """Check an edited collection's declared bound without reconstructing records."""
    limit = next(m.max_length for m in type(owner).model_fields[field].metadata if hasattr(m, "max_length"))
    value = getattr(owner, field)
    if len(value) > limit:
        raise ValidationError.from_exception_data("Configuration", [{"type": "too_long", "loc": path,
            "input": None, "ctx": {"field_type": "Dictionary" if isinstance(value, dict) else "List",
                                    "max_length": limit, "actual_length": len(value)}}])


def update_options(settings, options_type, patch):
    """Validate scalar settings, retaining already-valid separately owned records."""
    options = options_type.model_validate({**{name: getattr(settings, name) for name in options_type.model_fields}, **patch})
    return settings.model_copy(update=options.model_dump())


def uid() -> str:
    return str(uuid.uuid4())


def mac(value: str) -> str:
    if not (re.fullmatch(r"[0-9a-fA-F]{12}", value) or
            re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value) or
            re.fullmatch(r"(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", value) or
            re.fullmatch(r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}", value)):
        raise ValueError("Use a six-octet unicast MAC address")
    raw = bytes.fromhex(re.sub(r"[:.\-]", "", value))
    if not any(raw) or raw[0] & 1:
        raise ValueError("Source MAC must be nonzero unicast")
    return raw.hex(":")


def numeric_oid(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    value = value.strip()
    if not re.fullmatch(r"\d+(?:\.\d+)+", value):
        raise ValueError("Enter a full numeric OID")
    arcs = tuple(int(x) for x in value.split("."))
    if not 2 <= len(arcs) <= 128 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39) or any(x > 4294967295 for x in arcs):
        raise ValueError("OID exceeds SMI limits")
    return str(ObjectIdentifier(arcs))


def numeric_oid_prefix(value: str) -> str:
    value = value.strip()
    if not re.fullmatch(r"\d+(?:\.\d+)*", value):
        raise ValueError("Enter a numeric OID prefix")
    if "." not in value:
        root = int(value)
        if root > 2:
            raise ValueError("OID prefix root must be 0, 1, or 2")
        return str(root)
    return numeric_oid(value)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_default=True)

    @model_validator(mode="after")
    def octet_limits(self):
        limits = {"sys_descr":255, "description":255, "contact":255, "location":255, "alias":64}
        if isinstance(self, CredentialAuth):
            limits["username"] = 32
        for key, limit in limits.items():
            value = getattr(self, key, None)
            if isinstance(value, str) and len(value.encode()) > limit:
                raise ValueError(f"{key} exceeds its {limit}-octet wire limit")
        if type(self).__name__ in ("Switch", "Port") and len(self.name.encode()) > 255:
            raise ValueError("name exceeds its 255-octet wire limit")
        return self


class Identity(Record):
    sys_descr: str = Field(default="Generic SNMP Switch Emulator", max_length=255)
    sys_object_id: str | None = None

    _oid = field_validator("sys_object_id")(numeric_oid)


LldpMode = Literal["txAndRx", "txOnly", "rxOnly", "disabled"]
LldpPortIdSubtype = Literal[
    "interfaceAlias",
    "portComponent",
    "macAddress",
    "networkAddress",
    "interfaceName",
    "agentCircuitId",
    "local",
]
LLDP_PORT_ID_SUBTYPE_CODES: dict[str, int] = {
    "interfaceAlias": 1,
    "portComponent": 2,
    "macAddress": 3,
    "networkAddress": 4,
    "interfaceName": 5,
    "agentCircuitId": 6,
    "local": 7,
}


class LldpTxTlvs(Record):
    port_desc: bool = True
    sys_name: bool = True
    sys_desc: bool = True
    sys_cap: bool = True
    mgmt_addr: bool = True
    port_vlan: bool = False
    vlan_name: bool = False
    max_frame_size: bool = False


def _clean_lldp_text(value: str | None, *, label: str, max_octets: int = 255) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    cleaned = value.strip()
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{label} cannot contain control characters")
    if len(cleaned.encode("utf-8")) > max_octets:
        raise ValueError(f"{label} exceeds its {max_octets}-octet wire limit")
    return cleaned


def _truncate_utf8(value: str, max_octets: int = 255) -> str:
    raw = value.encode("utf-8")
    if len(raw) <= max_octets:
        return value
    return raw[:max_octets].decode("utf-8", errors="ignore")


def validate_lldp_port_id_override(subtype: LldpPortIdSubtype, value: str | None) -> str | None:
    cleaned = _clean_lldp_text(value, label="LLDP Port ID override", max_octets=255)
    if cleaned is None:
        return None
    if subtype == "macAddress":
        return mac(cleaned)
    if subtype == "networkAddress":
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            raise ValueError("LLDP Port ID override must be a valid IPv4 or IPv6 address for networkAddress") from None
        if getattr(addr, "scope_id", None):
            raise ValueError("LLDP Port ID override cannot include an IPv6 zone identifier")
        if addr.is_unspecified or addr.is_multicast or str(addr) == "255.255.255.255":
            raise ValueError("LLDP Port ID override must be a specific unicast IP address")
        return str(addr)
    return cleaned


def valid_ipv4_host(value: str | None, *, label: str = "IPv4 address", required: bool = False) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise ValueError(f"{label} is required")
        return None
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError(f"{label} must be a valid IPv4 address") from None
    if addr.is_unspecified or addr.is_multicast or str(addr) == "255.255.255.255":
        raise ValueError(f"{label} must be a specific unicast IPv4 address")
    return str(addr)


class Switch(Record):
    id: str = Field(default_factory=uid)
    name: str = Field(default="Switch Lab", max_length=255)
    description: str = Field(default="Generic Ethernet switch management simulation", max_length=255)
    contact: str = Field(default="", max_length=255)
    location: str = Field(default="", max_length=255)
    identity: Identity = Field(default_factory=Identity)
    base_mac: str = "02:00:00:00:00:01"
    management_ip: str | None = None
    lldp_enabled: bool = True
    powered_on: bool = True
    port_count: int = Field(default=0, ge=0, le=256)
    next_bridge_port: int = Field(default=1, ge=1, le=65536, strict=True)
    next_if_index: int = Field(default=101, ge=1, le=2147483648, strict=True)
    legacy_vlan: int = Field(default=1, ge=1, le=4094)
    aging_seconds: int = Field(default=300, ge=10, le=1000000)
    arp_aging_seconds: int = Field(default=300, ge=10, le=1000000)
    fdb_limit: int = Field(default=16384, ge=1, le=100000)
    endpoint_limit: int = Field(default=10000, ge=1, le=10000)
    source_limit: int = Field(default=40000, ge=1, le=40000)
    queue_limit: int = Field(default=1024, ge=1, le=10000)

    _mac = field_validator("base_mac")(mac)

    @field_validator("management_ip")
    @classmethod
    def valid_management_ip(cls, value):
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        addr = ipaddress.IPv4Address(value.strip())
        if addr.is_unspecified:
            raise ValueError("Management IP must be a specific IPv4 address")
        return str(addr)


class PortAuthentication(Record):
    control: Literal["force-authorized", "auto", "force-unauthorized"] = "force-authorized"
    method: Literal["dot1x", "mab", "dot1x-mab"] = "dot1x-mab"
    host_mode: Literal["single-host", "multi-auth", "multi-host"] = "single-host"
    fallback_no_supplicant: bool = True
    fallback_reject: bool = False


class SupplicantProfile(Record):
    method: Literal["tls", "peap", "ttls", "teap"]
    identity: str = Field(min_length=1, max_length=1024)
    username: str = Field(default="", max_length=1024)
    password: str | None = Field(default=None, max_length=1024, repr=False)
    trust_id: str
    client_identity_id: str | None = None
    server_name: str | None = Field(default=None, max_length=253)
    inner_method: Literal["pap", "mschapv2", "eap-mschapv2", "tls"] | None = None
    machine_method: Literal["tls", "mschapv2"] | None = None
    machine_identity: str = Field(default="", max_length=1024)
    machine_client_identity_id: str | None = None
    machine_password: str | None = Field(default=None, max_length=1024, repr=False)
    teap_compat_freeradius: bool = False

    @field_validator("identity", "username", "password", "machine_identity", "machine_password")
    @classmethod
    def utf8_credentials(cls, value):
        if value is not None:
            try:
                value.encode("utf-8")
            except UnicodeError:
                raise ValueError("Supplicant text must be valid UTF-8") from None
        return value

    @field_validator("server_name")
    @classmethod
    def expected_name(cls, value):
        if value is None:
            return None
        value = value.strip()
        if not value:
            return None
        # One explicit DNS name, not a native-config fragment or a wildcard policy.
        try:
            value = value.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Enter a valid server DNS name") from None
        if len(value) > 253 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value) or any(not label or len(label)>63 for label in value.split(".")):
            raise ValueError("Enter a valid server DNS name")
        return value

    @model_validator(mode="after")
    def credentials(self):
        if self.client_identity_id == "":
            self.client_identity_id = None
        if self.machine_client_identity_id == "":
            self.machine_client_identity_id = None
        if self.method != "teap":
            self.teap_compat_freeradius = False
        if self.method == "peap":
            if self.inner_method is not None or self.machine_method is not None:
                raise ValueError("PEAP does not accept custom inner or machine method options")
            if not self.username or not self.password:
                raise ValueError("PEAP requires an inner username and password")
        elif self.method == "tls":
            if self.inner_method is not None or self.machine_method is not None:
                raise ValueError("EAP-TLS does not accept inner or machine method options")
        elif self.method == "ttls":
            if self.inner_method is None:
                self.inner_method = "pap"
            if self.inner_method not in ("pap", "mschapv2", "eap-mschapv2"):
                raise ValueError("EAP-TTLS inner method must be PAP, MSCHAPv2, or EAP-MSCHAPv2")
            if self.machine_method is not None:
                raise ValueError("EAP-TTLS does not support TEAP machine authentication")
            if not self.username or not self.password:
                raise ValueError("EAP-TTLS requires an inner username and password")
        elif self.method == "teap":
            if self.inner_method is not None and self.inner_method not in ("tls", "mschapv2"):
                raise ValueError("EAP-TEAP inner method must be EAP-TLS or EAP-MSCHAPv2")
            if self.machine_method is not None and self.machine_method not in ("tls", "mschapv2"):
                raise ValueError("EAP-TEAP machine method must be EAP-TLS or EAP-MSCHAPv2")
            if self.inner_method is None and self.machine_method is None:
                raise ValueError("EAP-TEAP requires a user inner method, a machine inner method, or both")
            if self.inner_method == "mschapv2" and (not self.username or not self.password):
                raise ValueError("EAP-TEAP with inner EAP-MSCHAPv2 requires an inner username and password")
            if self.machine_method is not None and not self.machine_identity:
                raise ValueError("EAP-TEAP machine authentication requires a machine identity")
            if self.machine_method == "mschapv2" and not self.machine_password:
                raise ValueError("EAP-TEAP machine EAP-MSCHAPv2 requires a machine password")
        return self


class RadiusMaterial(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(min_length=1, max_length=80)
    kind: Literal["ca", "client"]
    certificate: str | None = Field(default=None, max_length=262144, repr=False)
    private_key: str | None = Field(default=None, max_length=65536, repr=False)
    key_password: str | None = Field(default=None, max_length=1024, repr=False)
    csr: str | None = Field(default=None, max_length=65536, repr=False)
    csr_subject: str | None = Field(default=None, max_length=512)
    key_type: Literal["rsa2048", "rsa3072", "ec256"] | None = None
    endpoint_id: str | None = Field(default=None, max_length=128)
    enrollment_ca_id: str | None = Field(default=None, max_length=128)
    enrollment_request_id: str | None = Field(default=None, max_length=64)
    enrollment_template: str | None = Field(default=None, max_length=128)
    enrollment_status: Literal["pending_approval"] | None = None

    @model_validator(mode="after")
    def valid_material(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        public = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        try:
            if self.kind == "ca":
                if (not self.certificate or self.private_key or self.key_password or
                        self.csr or self.csr_subject or self.key_type or self.endpoint_id or
                        self.enrollment_ca_id or self.enrollment_request_id or
                        self.enrollment_template or self.enrollment_status):
                    raise ValueError()
                certificates = x509.load_pem_x509_certificates(self.certificate.encode())
                if not certificates or any(not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for c in certificates):
                    raise ValueError()
            elif self.certificate:
                if self.csr or self.enrollment_status or self.enrollment_request_id:
                    raise ValueError()
                certificates = x509.load_pem_x509_certificates(self.certificate.encode())
                if not certificates:
                    raise ValueError()
                key = serialization.load_pem_private_key((self.private_key or "").encode(), self.key_password.encode() if self.key_password else None)
                if public(key.public_key()) != public(certificates[0].public_key()):
                    raise ValueError()
            elif self.csr:
                if self.enrollment_status == "pending_approval":
                    if not self.enrollment_request_id or not re.fullmatch(r"\d{1,18}", self.enrollment_request_id):
                        raise ValueError()
                csr = x509.load_pem_x509_csr(self.csr.encode())
                if not csr.is_signature_valid:
                    raise ValueError()
                key = serialization.load_pem_private_key((self.private_key or "").encode(), self.key_password.encode() if self.key_password else None)
                if public(key.public_key()) != public(csr.public_key()):
                    raise ValueError()
            else:
                raise ValueError()
        except Exception:
            raise ValueError("Invalid certificate, key, or key password") from None
        return self


class CertificateAuthority(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(min_length=1, max_length=80)
    kind: Literal["adcs_certsrv", "adcs_rpc"] = "adcs_certsrv"
    url: str = Field(min_length=1, max_length=512)
    auth_mode: Literal["ntlm", "basic"] = "ntlm"
    username: str = Field(min_length=1, max_length=256)
    password: str | None = Field(default=None, max_length=1024, repr=False)
    default_template: str | None = Field(default=None, max_length=128)
    tls_verify: Literal["system", "trust_bundle", "insecure", "none"] = "system"
    tls_trust_id: str | None = Field(default=None, max_length=128)
    timeout_seconds: float = Field(default=15.0, ge=3.0, le=60.0, allow_inf_nan=False)
    ca_name: str | None = Field(default=None, max_length=128)
    ldap_host: str | None = Field(default=None, max_length=256)
    ldap_port: int | None = Field(default=None, ge=1, le=65535)
    ldap_transport: Literal["sasl", "ldaps", "starttls"] | None = None

    @field_validator("label")
    @classmethod
    def valid_label(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Label is required")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("Label cannot contain control characters")
        return cleaned

    @field_validator("url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("CA server or URL is required")
        return cleaned

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Username is required")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("Username cannot contain control characters")
        try:
            cleaned.encode("utf-8")
        except UnicodeError:
            raise ValueError("Username must be valid UTF-8") from None
        return cleaned

    @field_validator("password")
    @classmethod
    def valid_password(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if "\0" in value:
            raise ValueError("Password cannot contain NUL bytes")
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ValueError("Password must be valid UTF-8") from None
        return value

    @field_validator("default_template")
    @classmethod
    def valid_default_template(cls, value: str | None) -> str | None:
        return normalize_template_name(value)

    @field_validator("tls_trust_id")
    @classmethod
    def valid_tls_trust_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("timeout_seconds")
    @classmethod
    def valid_timeout(cls, value: float) -> float:
        if not math.isfinite(value) or not 3.0 <= value <= 60.0:
            raise ValueError("Timeout must be between 3 and 60 seconds")
        return float(value)

    @model_validator(mode="after")
    def valid_tls_policy(self):
        if self.kind == "adcs_rpc":
            if self.auth_mode != "ntlm":
                raise ValueError("Native AD CS (MS-ICPR) supports NTLM authentication only")
            self.url = normalize_adcs_rpc_url(self.url)
            self.ca_name = normalize_ca_name(self.ca_name)
            norm_ldap_host, embedded_port, hinted_transport = normalize_ldap_host_input(self.ldap_host)
            self.ldap_host = norm_ldap_host
            if embedded_port is not None and self.ldap_port is None:
                self.ldap_port = embedded_port
            if hinted_transport is not None and self.ldap_transport is None:
                self.ldap_transport = hinted_transport

            if self.ldap_transport is None:
                if "tls_verify" in self.model_fields_set and self.tls_verify != "none":
                    self.ldap_transport = "ldaps"
                else:
                    self.ldap_transport = "sasl"
                    self.tls_verify = "none"
                    self.tls_trust_id = None

            if self.ldap_transport == "sasl":
                if "tls_verify" in self.model_fields_set and self.tls_verify == "trust_bundle":
                    raise ValueError(
                        "Trusted CA TLS verification cannot be combined with LDAP SASL (port 389); "
                        "select LDAPS or StartTLS."
                    )
                self.tls_verify = "none"
                self.tls_trust_id = None
            else:
                if self.tls_verify == "none":
                    raise ValueError("LDAPS and StartTLS require a TLS verification mode (system, trust_bundle, or insecure)")
                if self.tls_verify == "trust_bundle":
                    if not self.tls_trust_id:
                        raise ValueError("Select a trusted CA certificate when TLS verification uses an imported CA")
                else:
                    self.tls_trust_id = None
            return self

        self.ca_name = None
        self.ldap_host = None
        self.ldap_port = None
        self.ldap_transport = None

        explicit_scheme = extract_certsrv_scheme(self.url)
        if explicit_scheme == "https" and self.tls_verify == "none":
            raise ValueError(
                "Plaintext HTTP (no TLS) cannot be combined with an https:// URL; "
                "choose an HTTPS TLS mode or enter an http:// URL or bare hostname."
            )
        if explicit_scheme == "http":
            if self.tls_verify == "trust_bundle":
                raise ValueError(
                    "Trusted CA TLS verification cannot be used with a plaintext http:// URL; "
                    "switch to HTTPS or select HTTP (no TLS)."
                )
            self.tls_verify = "none"
            self.tls_trust_id = None

        default_scheme: Literal["http", "https"] = "http" if self.tls_verify == "none" else "https"
        self.url = normalize_certsrv_url(self.url, default_scheme=default_scheme)

        if self.tls_verify == "trust_bundle":
            if not self.tls_trust_id:
                raise ValueError("Select a trusted CA certificate when TLS verification uses an imported CA")
        else:
            self.tls_trust_id = None
        return self


class SupplicantTemplate(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(min_length=1, max_length=80)
    revision: int = Field(default=0, ge=0)
    profile: SupplicantProfile


class RadiusServer(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(min_length=1, max_length=80)
    enabled: bool = True
    address: str
    port: int = Field(default=1812, ge=1, le=65535)
    secret: str = Field(min_length=1, max_length=1024, repr=False)
    source_address: str | None = None

    @field_validator("secret")
    @classmethod
    def secret_bytes(cls, value):
        try:
            valid = "\0" not in value and 1 <= len(value.encode("utf-8")) <= 4096
        except UnicodeError:
            valid = False
        if not valid:
            raise ValueError("Shared secret must be UTF-8 without NUL, at most 4096 octets")
        return value

    @field_validator("address", "source_address")
    @classmethod
    def addresses(cls, value):
        return str(ipaddress.ip_address(value)) if value is not None else None

    @model_validator(mode="after")
    def address_family(self):
        if self.source_address and ipaddress.ip_address(self.source_address).version != ipaddress.ip_address(self.address).version:
            raise ValueError("RADIUS source and destination address families must match")
        return self


class AccountingOptions(Record):
    enabled: bool = False
    response_timeout_seconds: int = Field(default=3, ge=1, le=60)
    attempts: int = Field(default=3, ge=1, le=10)
    retry_backoff_seconds: int = Field(default=1, ge=0, le=30)
    interim_seconds: int | None = Field(default=None, ge=0, le=1000000)

    @field_validator("interim_seconds")
    @classmethod
    def interval(cls, value):
        if value is not None and 0 < value < 60:
            raise ValueError("Interim interval must be zero, absent, or at least 60 seconds")
        return value

class AccountingSettings(AccountingOptions):
    targets: list[RadiusServer] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def target_ids(self):
        if len({target.id for target in self.targets}) != len(self.targets):
            raise ValueError("Accounting target IDs must be distinct")
        return self


class DynamicSender(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(min_length=1, max_length=80)
    enabled: bool = True
    address: str
    secret: str = Field(min_length=1, max_length=1024, repr=False)

    @field_validator("address")
    @classmethod
    def source_ip(cls, value):
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return str(ip)

    @field_validator("secret")
    @classmethod
    def secret_bytes(cls, value):
        return RadiusServer.secret_bytes(value)


class DynamicOptions(Record):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=3799, ge=1, le=65535)
    require_event_timestamp: bool = False
    require_message_authenticator: bool = False

    @field_validator("host")
    @classmethod
    def bind_ip(cls, value):
        return str(ipaddress.ip_address(value))

class DynamicSettings(DynamicOptions):
    senders: list[DynamicSender] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def sender_ids(self):
        if len({sender.id for sender in self.senders}) != len(self.senders):
            raise ValueError("Dynamic sender IDs must be distinct")
        self.check_sender_addresses()
        return self

    def check_sender_addresses(self):
        addresses = [sender.address for sender in self.senders if sender.enabled]
        if len(set(addresses)) != len(addresses):
            configuration_error("Enabled dynamic sender IPs must be distinct")


class RadiusOptions(Record):
    response_timeout_seconds: int = Field(default=3, ge=1, le=60)
    attempts: int = Field(default=3, ge=1, le=10)
    exchange_timeout_seconds: int = Field(default=60, ge=1, le=60)
    failed_cycle_retry_seconds: int = Field(default=60, ge=1, le=86400)
    discovery_seconds: int = Field(default=3, ge=1, le=3600)
    reauthentication_seconds: int = Field(default=0, ge=0, le=1000000)
    inactivity_seconds: int = Field(default=0, ge=0, le=1000000)
    nas_identifier: str | None = Field(default=None, max_length=253)
    nas_ip_address: str | None = None
    mab_case: Literal["lower", "upper"] = "lower"
    mab_separator: Literal["", ":", "-"] = ""
    station_case: Literal["lower", "upper"] = "upper"
    station_separator: Literal["", ":", "-"] = "-"
    accept_non_rfc_attributes: bool = True

    @field_validator("nas_identifier")
    @classmethod
    def identifier_octets(cls, value):
        if value is not None:
            try:
                valid = 1 <= len(value.encode("utf-8")) <= 253
            except UnicodeError:
                valid = False
            if not valid:
                raise ValueError("NAS identifier must contain 1–253 UTF-8 octets")
        return value

    @field_validator("nas_ip_address")
    @classmethod
    def advertised_ipv4(cls, value):
        return str(ipaddress.IPv4Address(value)) if value is not None else None

class RadiusSettings(RadiusOptions):
    accounting: AccountingSettings = Field(default_factory=AccountingSettings)
    dynamic_authorization: DynamicSettings = Field(default_factory=DynamicSettings)
    servers: list[RadiusServer] = Field(default_factory=list, max_length=16)
    materials: dict[str, RadiusMaterial] = Field(default_factory=dict, max_length=128)
    templates: dict[str, SupplicantTemplate] = Field(default_factory=dict, max_length=256)
    certificate_authorities: dict[str, CertificateAuthority] = Field(default_factory=dict, max_length=32)

    @model_validator(mode="after")
    def ids(self):
        if len({s.id for s in self.servers}) != len(self.servers):
            raise ValueError("RADIUS server IDs must be distinct")
        if any(key != value.id for collection in (self.materials, self.templates, self.certificate_authorities) for key, value in collection.items()):
            raise ValueError("RADIUS record keys must match IDs")
        return self


class Port(Record):
    id: str = Field(default_factory=uid)
    bridge_port: int = Field(ge=1, le=65535)
    if_index: int = Field(ge=1, le=2147483647)
    name: str = Field(max_length=255)
    alias: str = Field(default="", max_length=64)
    admin_up: bool = True
    mode: Literal["direct", "shared"] = "direct"
    shared_partner: bool = False
    forced_down: bool = False
    speed: int = Field(default=1000000000, ge=1, le=400000000000)
    mtu: int = Field(default=1500, ge=64, le=9216)
    pvid: int = Field(default=1, ge=1, le=4094)
    admitted: list[int] = Field(default_factory=lambda: [1], max_length=4094)
    untagged: list[int] = Field(default_factory=lambda: [1], max_length=4094)
    forbidden: list[int] = Field(default_factory=list, max_length=4094)
    link_notifications: bool = True
    lldp_mode: LldpMode = "txAndRx"
    lldp_notification_enable: bool = False
    lldp_port_id_subtype: LldpPortIdSubtype = "interfaceName"
    lldp_port_id_override: str | None = None
    lldp_port_desc_override: str | None = None
    lldp_tx_tlvs: LldpTxTlvs = Field(default_factory=LldpTxTlvs)
    authentication: PortAuthentication = Field(default_factory=PortAuthentication)

    @field_validator("lldp_port_desc_override")
    @classmethod
    def valid_lldp_port_desc_override(cls, value):
        return _clean_lldp_text(value, label="LLDP port description override", max_octets=255)

    @model_validator(mode="after")
    def valid_lldp_port_id(self):
        self.lldp_port_id_override = validate_lldp_port_id_override(
            self.lldp_port_id_subtype, self.lldp_port_id_override
        )
        return self

    @model_validator(mode="before")
    @classmethod
    def native_default(cls, value):
        # Saved ports without independent egress settings retain their native VLAN.
        if isinstance(value, dict) and "untagged" not in value:
            return {**value, "untagged": [value.get("pvid", 1)]}
        return value


class Vlan(Record):
    vid: int = Field(ge=1, le=4094)
    name: str = ""
    fdb_id: int = Field(ge=1, le=4294967295)
    svi_ip: str | None = None

    @field_validator("name")
    @classmethod
    def valid_name(cls, v):
        if len(v.encode()) > 32:
            raise ValueError("VLAN name is limited to 32 UTF-8 octets")
        return v

    @field_validator("svi_ip")
    @classmethod
    def valid_svi_ip(cls, value):
        return valid_ipv4_host(value, label="VLAN SVI IP")


class StaticArpEntry(Record):
    id: str = Field(default_factory=uid)
    ip_address: str
    mac: str
    vid: int = Field(default=1, ge=1, le=4094)
    port_id: str = Field(min_length=1, max_length=128)

    _mac = field_validator("mac")(mac)

    @field_validator("ip_address")
    @classmethod
    def valid_ip(cls, value):
        return valid_ipv4_host(value, label="Static ARP IP", required=True)


class Source(Record):
    id: str = Field(default_factory=uid)
    mac: str
    tag: int | Literal["untagged"] = "untagged"
    ip_address: str | None = None
    target_ip: str | None = None
    initial_delay_ms: int = Field(default=1000, ge=1, le=86400000)
    interval_ms: int = Field(default=30000, ge=1, le=86400000)
    octets: int = Field(default=64, ge=64, le=9216)
    supplicant: SupplicantProfile | None = None

    _mac = field_validator("mac")(mac)

    @field_validator("tag")
    @classmethod
    def tag_range(cls, value):
        if value != "untagged" and not 1 <= value <= 4094:
            raise ValueError("VID must be 1–4094, or untagged")
        return value

    @field_validator("ip_address")
    @classmethod
    def valid_source_ip(cls, value):
        return valid_ipv4_host(value, label="Source IP")

    @field_validator("target_ip")
    @classmethod
    def valid_target_ip(cls, value):
        return valid_ipv4_host(value, label="Target IP")

    @model_validator(mode="after")
    def target_requires_source_ip(self):
        if self.target_ip is not None and self.ip_address is None:
            raise ValueError("Set a source IPv4 address when configuring a target IP")
        return self


class Endpoint(Record):
    id: str = Field(default_factory=uid)
    name: str = Field(max_length=255, min_length=1)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=30)
    active: bool = True
    sources: list[Source] = Field(default_factory=list, max_length=4096)
    revision: int = 0

    @model_validator(mode="after")
    def unique_sources(self):
        if len({s.id for s in self.sources}) != len(self.sources):
            raise ValueError("Source IDs must be unique within an endpoint")
        return self


class View(Record):
    id: str = Field(default_factory=uid)
    name: str = Field(max_length=80)
    includes: list[str] = Field(min_length=1, max_length=32)

    @field_validator("includes")
    @classmethod
    def validate_oids(cls, values):
        return [numeric_oid_prefix(v) for v in values]


def default_views(*, legacy=False):
    views = {"all": View(id="all", name="All implemented objects" if legacy else "iso",
                         includes=["1.3.6.1.2.1"] if legacy else ["1"])}
    if not legacy:
        views["internet"] = View(id="internet", name="internet", includes=["1.3.6.1"])
    views["interfaces"] = View(id="interfaces", name="Identity and interfaces",
        includes=["1.3.6.1.2.1.1", "1.3.6.1.2.1.2", "1.3.6.1.2.1.31"])
    return views


class PollingAccess(Record):
    enabled: bool = False
    view_id: str = "all"
    networks: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("networks")
    @classmethod
    def cidrs(cls, values):
        return [str(ipaddress.ip_network(v, strict=False)) for v in values]


class WritingAccess(PollingAccess):
    view_id: str | None = None


SecurityLevel = Literal["noAuthNoPriv", "authNoPriv", "authPriv"]
AuthProtocol = Literal["md5", "sha1", "sha224", "sha256", "sha384", "sha512"]
PrivProtocol = Literal["des", "aes128", "aes192", "aes256"]


class CredentialAuth(Record):
    label: str = Field(max_length=80)
    version: Literal["2c", "3"] = "2c"
    username: str = Field(default="", max_length=32)
    security_level: SecurityLevel = "noAuthNoPriv"
    auth_protocol: AuthProtocol = "sha256"
    priv_protocol: PrivProtocol = "aes128"
    community: str | None = Field(default=None, max_length=255, repr=False)
    auth_key: str | None = Field(default=None, max_length=255, repr=False)
    priv_key: str | None = Field(default=None, max_length=255, repr=False)

    @model_validator(mode="before")
    @classmethod
    def new_user_profile(cls, value):
        if isinstance(value, dict) and value.get("version") == "3" and "security_level" not in value:
            return {**value, "security_level": "authPriv"}
        return value

    @model_validator(mode="after")
    def security(self):
        if self.version == "2c" and not self.community:
            raise ValueError("A community is required")
        if self.version == "2c" and self.security_level != "noAuthNoPriv":
            raise ValueError("SNMPv2c uses noAuthNoPriv; select SNMPv3 for authentication/privacy")
        if self.version == "3":
            if not self.username:
                raise ValueError("A v3 username is required")
            if self.security_level != "noAuthNoPriv" and len(self.auth_key or "") < 8:
                raise ValueError("Authentication passphrase requires at least 8 characters")
            if self.security_level == "authPriv" and len(self.priv_key or "") < 8:
                raise ValueError("Privacy passphrase requires at least 8 characters")
        return self


class Credential(CredentialAuth):
    id: str = Field(default_factory=uid)
    enabled: bool = True


class Community(Credential):
    version: Literal["2c"] = "2c"
    polling: PollingAccess = Field(default_factory=PollingAccess)
    writing: WritingAccess = Field(default_factory=WritingAccess)


class UsmUser(Credential):
    version: Literal["3"] = "3"
    security_level: SecurityLevel = "authPriv"
    group_id: str | None = None


class AccessGroup(Record):
    id: str = Field(default_factory=uid)
    label: str = Field(max_length=80)
    minimum_security_level: SecurityLevel = "authPriv"
    polling: PollingAccess = Field(default_factory=PollingAccess)
    writing: WritingAccess = Field(default_factory=WritingAccess)


class LegacyCredential(Credential):
    polling: PollingAccess = Field(default_factory=PollingAccess)
    writing: WritingAccess = Field(default_factory=WritingAccess)


def incoming_policy(cfg, credential):
    return credential if credential.version == "2c" else cfg.groups.get(credential.group_id)


class Target(Record):
    id: str = Field(default_factory=uid)
    address: str
    port: int = Field(default=162, ge=1, le=65535)
    credential_id: str
    enabled: bool = True
    types: list[Literal["linkUp", "linkDown", "coldStart", "lldpRemTablesChange"]] = Field(default_factory=lambda: ["linkUp", "linkDown", "coldStart"])
    source_address: str | None = None

    @field_validator("address", "source_address")
    @classmethod
    def ip(cls, v):
        return str(ipaddress.ip_address(v)) if v else v


class SnmpSettings(Record):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=161, ge=1, le=65535)
    max_varbinds: int = Field(default=256, ge=1, le=1000)

    @field_validator("host")
    @classmethod
    def host_ip(cls, value):
        return str(ipaddress.ip_address(value))


def check_material_dependents(
    materials: dict[str, RadiusMaterial],
    templates: dict[str, SupplicantTemplate],
    endpoints: dict[str, Endpoint],
    material_id: str,
    certificate_authorities: dict[str, CertificateAuthority] | None = None,
    *,
    material_label: str | None = None,
) -> None:
    current = materials.get(material_id)
    refs: list[str] = []
    for ep in endpoints.values():
        for src in ep.sources:
            if src.supplicant is None:
                continue
            roles: list[str] = []
            if src.supplicant.trust_id == material_id and (current is None or current.kind != "ca"):
                roles.append("Trust CA")
            if src.supplicant.client_identity_id == material_id and (current is None or current.kind != "client"):
                roles.append("Client cert")
            if src.supplicant.machine_client_identity_id == material_id and (current is None or current.kind != "client"):
                roles.append("Machine cert")
            if roles:
                refs.append(f'endpoint "{ep.name}" ({src.mac}, {", ".join(roles)})')
    for tpl in templates.values():
        roles = []
        if tpl.profile.trust_id == material_id and (current is None or current.kind != "ca"):
            roles.append("Trust CA")
        if tpl.profile.client_identity_id == material_id and (current is None or current.kind != "client"):
            roles.append("Client cert")
        if tpl.profile.machine_client_identity_id == material_id and (current is None or current.kind != "client"):
            roles.append("Machine cert")
        if roles:
            refs.append(f'supplicant template "{tpl.label}" ({", ".join(roles)})')
    if certificate_authorities:
        for ca in certificate_authorities.values():
            if ca.tls_verify == "trust_bundle" and ca.tls_trust_id == material_id and (current is None or current.kind != "ca"):
                refs.append(f'certificate authority "{ca.label}" (TLS trust)')
    if not refs:
        return
    preview = "; ".join(refs[:5])
    if len(refs) > 5:
        preview += f"; and {len(refs) - 5} more"
    subject = f'"{material_label}"' if material_label else "this certificate"
    if current is None:
        configuration_error(f"Cannot delete {subject}: still in use by {preview}")
    configuration_error(f"Cannot change {subject}: still in use by {preview}")


class Configuration(Record):
    schema_version: Literal[5] = 5
    radius: RadiusSettings = Field(default_factory=RadiusSettings)
    switch: Switch = Field(default_factory=Switch)
    ports: dict[str, Port] = Field(default_factory=dict)
    vlans: dict[int, Vlan] = Field(default_factory=lambda: {1: Vlan(vid=1, name="Default", fdb_id=1001)})
    endpoints: dict[str, Endpoint] = Field(default_factory=dict)
    attachments: dict[str, str] = Field(default_factory=dict)
    paused: bool = False
    snmp: SnmpSettings = Field(default_factory=SnmpSettings)
    views: dict[str, View] = Field(default_factory=default_views)
    credentials: dict[str, Annotated[Community | UsmUser, Field(discriminator="version")]] = Field(default_factory=dict)
    groups: dict[str, AccessGroup] = Field(default_factory=dict)
    targets: dict[str, Target] = Field(default_factory=dict)
    static_arp: dict[str, StaticArpEntry] = Field(default_factory=dict, max_length=1024)

    @staticmethod
    def migrate_port_inventory(value):
        raw = copy.deepcopy(value)
        hardware = raw.get("switch", {})
        if not isinstance(hardware, dict) or {"next_bridge_port", "next_if_index"} & hardware.keys():
            raise ValueError("Legacy configuration cannot contain port allocators")
        ports = raw.get("ports", {})
        if not isinstance(ports, dict):
            raise ValueError("Configuration ports must be an object")
        ports = [Port.model_validate(p) for p in ports.values()]
        raw["switch"] = {**hardware,
            "next_bridge_port": max((p.bridge_port for p in ports), default=0) + 1,
            "next_if_index": max((p.if_index for p in ports), default=100) + 1}
        raw["schema_version"] = 5
        return raw

    @model_validator(mode="before")
    @classmethod
    def migrate_credentials(cls, value):
        if not isinstance(value, dict):
            return value
        version = value.get("schema_version", 5)
        if type(version) is not int:
            raise ValueError("Configuration schema version must be an integer")
        if version == 4:
            return cls.migrate_port_inventory(value)
        if version not in (1, 2, 3):
            hardware = value.get("switch")
            if version == 5 and isinstance(hardware, dict) and not {"next_bridge_port", "next_if_index"} <= hardware.keys():
                raise ValueError("Current configuration requires port allocators")
            return value
        ports, endpoints = value.get("ports", {}), value.get("endpoints", {})
        if (not isinstance(ports, dict) or not isinstance(endpoints, dict) or
                any(not isinstance(p, dict) for p in ports.values()) or
                any(not isinstance(e, dict) or not isinstance(e.get("sources", []), list) or
                    any(not isinstance(src, dict) for src in e.get("sources", [])) for e in endpoints.values())):
            raise ValueError("Configuration ports, endpoints and sources have invalid shapes")
        if "radius" in value or any("authentication" in p for p in ports.values()) or any("supplicant" in src for e in endpoints.values() for src in e.get("sources", [])):
            raise ValueError("Legacy configuration cannot contain RADIUS security settings")
        if version == 3:
            raw = copy.deepcopy(value)
            raw["schema_version"] = 4
            return cls.migrate_port_inventory(raw)
        if "groups" in value:
            raise ValueError("Legacy configuration cannot contain schema 3 groups")
        raw = copy.deepcopy(value)
        if version == 1:
            credentials = raw.get("credentials", {})
            targets = raw.get("targets", {})
            if not isinstance(credentials, dict) or not isinstance(targets, dict):
                raise ValueError("Configuration credentials and targets must be objects")
            for credential in credentials.values():
                if not isinstance(credential, dict) or "polling" in credential:
                    raise ValueError("Schema 1 credentials cannot contain schema 2 polling access")
                if "writing" in credential:
                    raise ValueError("Schema 1 credentials cannot contain SET access")
                if credential.get("purpose", "polling") not in ("polling", "notification"):
                    raise ValueError("Invalid schema 1 credential purpose")
            for target in targets.values():
                if not isinstance(target, dict):
                    raise ValueError("Configuration targets must be objects")
                credential_id = target.get("credential_id")
                if not isinstance(credential_id, str):
                    raise ValueError("Schema 1 target credential ID must be a string")
                credential = credentials.get(credential_id)
                if credential is not None and credential.get("purpose", "polling") != "notification":
                    raise ValueError("Schema 1 targets require notification credentials")
            for credential in credentials.values():
                credential["polling"] = {
                    "enabled": credential.pop("purpose", "polling") == "polling",
                    "view_id": credential.pop("view_id", "all"),
                    "networks": credential.pop("networks", []),
                }
        credentials = raw.get("credentials", {})
        if not isinstance(credentials, dict):
            raise ValueError("Configuration credentials must be objects")
        groups = {}
        for cid, fields in credentials.items():
            if not isinstance(cid, str) or not isinstance(fields, dict):
                raise ValueError("Configuration credentials must have string keys and object values")
            legacy = LegacyCredential.model_validate({"security_level": "noAuthNoPriv", **fields})
            credential = legacy.model_dump()
            if legacy.version == "3":
                # The old schema has no groups; this injective ID needs no allocator.
                gid = "user-policy:" + cid.encode("utf-8").hex()
                groups[gid] = dict(id=gid, label=legacy.label,
                    minimum_security_level=legacy.security_level,
                    polling=credential.pop("polling"), writing=credential.pop("writing"))
                credential["group_id"] = gid
            credentials[cid] = credential
        raw.update(schema_version=4, groups=groups)
        return cls.migrate_port_inventory(raw)

    @field_validator("credentials", mode="before")
    @classmethod
    def community_version_default(cls, values):
        if isinstance(values, dict):
            return {key: {"version": "2c", **value} if isinstance(value, dict) else value
                    for key, value in values.items()}
        return values

    @model_validator(mode="after")
    def references(self):
        if 1 not in self.vlans or self.switch.legacy_vlan not in self.vlans:
            raise ValueError("VLAN 1 and the legacy VLAN must exist")
        if len({v.fdb_id for v in self.vlans.values()}) != len(self.vlans):
            raise ValueError("FDB IDs must be distinct")
        if len(self.ports) != self.switch.port_count:
            raise ValueError("Port count must match the physical inventory")
        for attr in ("if_index", "bridge_port"):
            if len({getattr(p, attr) for p in self.ports.values()}) != len(self.ports):
                raise ValueError("Port indexes must be unique")
            if any(getattr(p, attr) >= getattr(self.switch, "next_" + attr) for p in self.ports.values()):
                raise ValueError("Port allocator must exceed every issued live index")
        for key, p in self.ports.items():
            self.check_port(key, p)
            if p.mode == "direct" and list(self.attachments.values()).count(key) > 1:
                configuration_error("Direct ports accept one endpoint")
        if any(k != e.id for k, e in self.endpoints.items()) or any(k != v.vid for k, v in self.vlans.items()):
            raise ValueError("Record keys must match their IDs")
        if not set(self.attachments) <= set(self.endpoints) or not set(self.attachments.values()) <= set(self.ports):
            raise ValueError("Invalid attachment reference")
        for profile in self.supplicant_profiles():
            self.check_profile(profile)
        for ca in self.radius.certificate_authorities.values():
            self.check_ca(ca)
        for c in self.credentials.values():
            self.check_credential(c)
        if any(key != group.id for key, group in self.groups.items()):
            raise ValueError("Group keys must match their IDs")
        for group in self.groups.values():
            self.check_policy(group)
        self.check_credential_identities()
        for t in self.targets.values():
            self.check_target(t)
        for family in ("credentials", "groups", "targets", "views"):
            self.check_snmp_limit(family)
        self.check_vlan_ips()
        if any(key != entry.id for key, entry in self.static_arp.items()):
            raise ValueError("Static ARP keys must match their IDs")
        self.check_static_arp_entries()
        return self

    def check_vlan_ips(self):
        seen_svis: dict[str, int] = {}
        for vid, v in self.vlans.items():
            if v.svi_ip is None:
                continue
            if v.svi_ip in seen_svis:
                configuration_error(f"Duplicate VLAN SVI IP {v.svi_ip} across VLANs {seen_svis[v.svi_ip]} and {vid}")
            seen_svis[v.svi_ip] = vid
            if self.switch.management_ip and v.svi_ip == self.switch.management_ip and vid != self.switch.legacy_vlan:
                configuration_error(
                    f"VLAN {vid} SVI IP {v.svi_ip} conflicts with switch management IP on VLAN {self.switch.legacy_vlan}"
                )

    def check_static_arp_entries(self):
        seen: set[tuple[int, str]] = set()
        for entry in self.static_arp.values():
            if entry.port_id not in self.ports:
                configuration_error("Static ARP entry references an unknown port")
            if entry.vid not in self.vlans:
                configuration_error("Static ARP entry references an unknown VLAN")
            key = (entry.vid, entry.ip_address)
            if key in seen:
                configuration_error(f"Duplicate static ARP entry for {entry.ip_address} on VLAN {entry.vid}")
            seen.add(key)


    def check_port(self, key, p):
        if key != p.id or p.pvid not in p.admitted or any(v not in self.vlans for v in p.admitted):
            configuration_error("Every PVID must be admitted; all memberships must exist")
        for field in ("admitted", "untagged", "forbidden"):
            memberships = getattr(p, field)
            if len(memberships) != len(set(memberships)):
                configuration_error("Duplicate VLAN membership")
            if any(v not in self.vlans for v in memberships):
                configuration_error("All VLAN memberships must exist")
        if not set(p.untagged) <= set(p.admitted) or set(p.forbidden) & set(p.admitted):
            configuration_error("Untagged VLANs must be admitted; forbidden VLANs cannot be admitted")

    def supplicant_profiles(self):
        yield from (t.profile for t in self.radius.templates.values())
        yield from (src.supplicant for e in self.endpoints.values() for src in e.sources if src.supplicant is not None)

    def check_profile(self, profile):
        if profile is None:
            return
        trust = self.radius.materials.get(profile.trust_id)
        if trust is None or trust.kind != "ca":
            configuration_error("Select an existing RADIUS trust bundle")
        if profile.client_identity_id is not None:
            identity = self.radius.materials.get(profile.client_identity_id)
            if identity is None or identity.kind != "client":
                configuration_error("Select an existing client certificate or CSR")
        if profile.machine_client_identity_id is not None:
            machine_identity = self.radius.materials.get(profile.machine_client_identity_id)
            if machine_identity is None or machine_identity.kind != "client":
                configuration_error("Select an existing client certificate or CSR")

    def check_ca(self, ca):
        if ca.tls_verify == "trust_bundle":
            trust = self.radius.materials.get(ca.tls_trust_id or "")
            if trust is None or trust.kind != "ca":
                configuration_error("Select an existing CA trust bundle for TLS verification")

    def check_material_dependents(self, ident, *, material_label: str | None = None):
        # Deletion/kind conversion can invalidate unchanged, even inactive,
        # templates, copied profiles, and CA TLS trust bundles. No certificate needs reparsing here.
        check_material_dependents(
            self.radius.materials,
            self.radius.templates,
            self.endpoints,
            ident,
            self.radius.certificate_authorities,
            material_label=material_label,
        )

    def check_policy(self, policy):
        if policy.polling.enabled and policy.polling.view_id not in self.views:
            configuration_error("Unknown read view")
        if policy.writing.enabled and policy.writing.view_id not in self.views:
            configuration_error("Select an existing write view")

    def check_credential(self, credential, *, unique=False):
        if credential.version == "3":
            if credential.group_id is not None and credential.group_id not in self.groups:
                configuration_error("Unknown SNMPv3 group")
        else:
            self.check_policy(credential)
        if unique and credential.enabled:
            self.check_credential_identities()

    def check_credential_identities(self):
        identities = [(c.version, c.username if c.version == "3" else c.community)
                      for c in self.credentials.values() if c.enabled]
        if len(identities) != len(set(identities)):
            configuration_error("Enabled communities and usernames must be unique")

    def check_target(self, target):
        if target.credential_id not in self.credentials:
            configuration_error("Unknown target credential")
        if target.source_address and ipaddress.ip_address(target.source_address).version != ipaddress.ip_address(target.address).version:
            configuration_error("Target and source IP families must match")

    def check_snmp_limit(self, family):
        if len(getattr(self, family)) > 100:
            configuration_error("At most 100 credentials, groups, targets and views")


class Link(Record):
    id: str = Field(default_factory=uid)
    a_switch_id: str = Field(min_length=1, max_length=64)
    a_port_id: str = Field(min_length=1, max_length=128)
    b_switch_id: str = Field(min_length=1, max_length=64)
    b_port_id: str = Field(min_length=1, max_length=128)
    speed_mbps: int = Field(default=1000, ge=1, le=400000)
    admin_up: bool = True
    stp_blocked: bool = False
    label: str = Field(default="", max_length=128)

    @model_validator(mode="after")
    def distinct_switches(self):
        if self.a_switch_id == self.b_switch_id:
            raise ValueError("Link endpoints must belong to different switches")
        return self


def port_mac_bytes(base_mac: str, bridge_port: int) -> bytes:
    """Derive a locally-administered unicast port MAC from switch base_mac + bridge_port."""
    base_int = int(base_mac.replace(":", ""), 16)
    raw = ((base_int + bridge_port) % (1 << 48)).to_bytes(6, "big")
    return bytes([(raw[0] | 0x02) & 0xFE]) + raw[1:]


def port_mac(base_mac: str, bridge_port: int) -> str:
    """Return the colon-separated lowercase MAC derived for a switch bridge port."""
    return ":".join(f"{octet:02x}" for octet in port_mac_bytes(base_mac, bridge_port))


def random_switch_base_mac(occupied: Iterable[str] = (), *, block_size: int = 256) -> str:
    """Allocate a random locally-administered unicast switch base MAC aligned to a 65,536-MAC block
    (02:XX:XX:XX:00:00) whose base MAC and first block_size derived port MACs do not collide."""
    occupied_set = {m.lower() for m in occupied}
    span = max(1, block_size)
    for _ in range(1024):
        rnd = secrets.token_bytes(3)
        candidate = f"02:{rnd[0]:02x}:{rnd[1]:02x}:{rnd[2]:02x}:00:00"
        if candidate in occupied_set:
            continue
        if any(port_mac(candidate, bp) in occupied_set for bp in range(1, span + 1)):
            continue
        return candidate
    raise RuntimeError("Could not allocate a non-colliding switch base MAC")


def copy_radius_settings(src_cfg: Configuration, dst_cfg: Configuration) -> RadiusSettings:
    """Copy RADIUS auth/accounting/CoA settings from src_cfg onto dst_cfg while keeping
    dst_cfg's own NAS identity/IP overrides, CoA listen host/port, and shared library records."""
    src_r = src_cfg.radius
    dst_r = dst_cfg.radius
    src_ips = {
        ip for ip in (src_cfg.switch.management_ip, src_cfg.snmp.host, src_r.nas_ip_address)
        if ip and ip not in ("0.0.0.0", "::")
    }
    dst_ips = {
        ip for ip in (dst_cfg.switch.management_ip, dst_cfg.snmp.host, dst_r.nas_ip_address)
        if ip and ip not in ("0.0.0.0", "::")
    }

    def adapt_servers(items: list[RadiusServer]) -> list[RadiusServer]:
        copied = []
        for srv in items:
            dump = srv.model_dump()
            if dump.get("source_address") in src_ips and dump["source_address"] not in dst_ips:
                dump["source_address"] = None
            copied.append(RadiusServer.model_validate(dump))
        return copied

    options = {
        name: getattr(src_r, name)
        for name in RadiusOptions.model_fields
        if name not in ("nas_identifier", "nas_ip_address")
    }
    accounting = AccountingSettings.model_validate({
        **src_r.accounting.model_dump(),
        "targets": [s.model_dump() for s in adapt_servers(src_r.accounting.targets)],
    })
    dynamic = DynamicSettings.model_validate({
        "enabled": src_r.dynamic_authorization.enabled,
        "host": dst_r.dynamic_authorization.host,
        "port": dst_r.dynamic_authorization.port,
        "require_event_timestamp": src_r.dynamic_authorization.require_event_timestamp,
        "require_message_authenticator": src_r.dynamic_authorization.require_message_authenticator,
        "senders": [sender.model_dump() for sender in src_r.dynamic_authorization.senders],
    })
    return RadiusSettings(
        **options,
        nas_identifier=dst_r.nas_identifier,
        nas_ip_address=dst_r.nas_ip_address,
        servers=adapt_servers(src_r.servers),
        accounting=accounting,
        dynamic_authorization=dynamic,
        materials=copy.deepcopy(dst_r.materials),
        templates=copy.deepcopy(dst_r.templates),
        certificate_authorities=copy.deepcopy(dst_r.certificate_authorities),
    )


def effective_management_ip(cfg: Configuration) -> str | None:
    """Return the switch's advertised IPv4 management address for LLDP-MIB."""
    if cfg.switch.management_ip:
        return cfg.switch.management_ip
    try:
        addr = ipaddress.ip_address(cfg.snmp.host)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address) and not addr.is_unspecified:
        return str(addr)
    return None


def _auto_lldp_network_address(cfg: Configuration) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    mgmt_ip = effective_management_ip(cfg)
    if mgmt_ip:
        return ipaddress.IPv4Address(mgmt_ip)
    try:
        addr = ipaddress.ip_address(cfg.snmp.host)
        if not addr.is_unspecified and not getattr(addr, "scope_id", None):
            return addr
    except ValueError:
        pass
    for vid in sorted(cfg.vlans):
        svi = cfg.vlans[vid].svi_ip
        if svi:
            return ipaddress.IPv4Address(svi)
    return ipaddress.IPv4Address("0.0.0.0")


def resolve_lldp_port_id(cfg: Configuration, port: Port) -> tuple[int, bytes, str]:
    """Return (subtype_code, wire_octets, display_text) for LLDP Port ID TLV."""
    subtype = port.lldp_port_id_subtype
    code = LLDP_PORT_ID_SUBTYPE_CODES[subtype]
    override = port.lldp_port_id_override
    if subtype == "macAddress":
        text = override if override is not None else port_mac(cfg.switch.base_mac, port.bridge_port)
        return code, bytes.fromhex(text.replace(":", "")), text
    if subtype == "networkAddress":
        addr = ipaddress.ip_address(override) if override is not None else _auto_lldp_network_address(cfg)
        family = b"\x01" if addr.version == 4 else b"\x02"
        return code, family + addr.packed, str(addr)
    if override is not None:
        return code, override.encode("utf-8"), override
    if subtype == "interfaceAlias":
        text = port.alias.strip() or port.name
    elif subtype == "portComponent":
        text = f"port-{port.bridge_port}"
    elif subtype == "agentCircuitId":
        text = _truncate_utf8(f"{cfg.switch.name}:{port.name}", 255)
    elif subtype == "local":
        text = str(port.if_index)
    else:
        text = port.name
    return code, text.encode("utf-8"), text


def resolve_lldp_port_desc(port: Port) -> str:
    """Return the local/advertised IEEE 802.1AB Port Description string."""
    if port.lldp_port_desc_override is not None:
        return port.lldp_port_desc_override
    return port.alias or port.name


def lldp_basic_tlv_bits(tlvs: LldpTxTlvs) -> bytes:
    """Encode lldpPortConfigTLVsTxEnable (BITS: portDesc(0), sysName(1), sysDesc(2), sysCap(3))."""
    mask = 0
    if tlvs.port_desc:
        mask |= 0x80
    if tlvs.sys_name:
        mask |= 0x40
    if tlvs.sys_desc:
        mask |= 0x20
    if tlvs.sys_cap:
        mask |= 0x10
    return bytes([mask])


def lldp_dot3_tlv_bits(tlvs: LldpTxTlvs) -> bytes:
    """Encode lldpXdot3PortConfigTLVsTxEnable (BITS: maxFrameSize(3) = 0x10)."""
    return b"\x10" if tlvs.max_frame_size else b"\x00"


def switch_l3_interfaces(cfg: Configuration) -> list[dict]:
    """Return the switch's own L3 IPv4 interfaces (per-VLAN SVIs + management IP)."""
    ports_sorted = sorted(cfg.ports.values(), key=lambda p: p.if_index)
    fallback_if = ports_sorted[0].if_index if ports_sorted else 1

    def vlan_if_index(vid: int) -> int:
        for p in ports_sorted:
            if vid in p.admitted and vid not in p.forbidden:
                return p.if_index
        return fallback_if

    interfaces: list[dict] = []
    seen_ips: set[str] = set()
    for vid in sorted(cfg.vlans):
        v = cfg.vlans[vid]
        if v.svi_ip:
            interfaces.append({
                "vid": vid,
                "vlan_name": v.name,
                "ip_address": v.svi_ip,
                "kind": "svi",
                "label": f"VLAN {vid} SVI",
                "if_index": vlan_if_index(vid),
            })
            seen_ips.add(v.svi_ip)

    mgmt_ip = cfg.switch.management_ip
    if not mgmt_ip:
        try:
            addr = ipaddress.ip_address(cfg.snmp.host)
        except ValueError:
            addr = None
        if isinstance(addr, ipaddress.IPv4Address) and not addr.is_unspecified and not addr.is_loopback:
            mgmt_ip = str(addr)
    if mgmt_ip and mgmt_ip not in seen_ips:
        lvid = cfg.switch.legacy_vlan if cfg.switch.legacy_vlan in cfg.vlans else 1
        interfaces.append({
            "vid": lvid,
            "vlan_name": cfg.vlans[lvid].name if lvid in cfg.vlans else f"VLAN {lvid}",
            "ip_address": mgmt_ip,
            "kind": "management",
            "label": "Management IP",
            "if_index": vlan_if_index(lvid),
        })
    interfaces.sort(key=lambda item: (item["vid"], item["ip_address"]))
    return interfaces


def allocate_lab_ip(vid: int = 1, occupied: Iterable[str] = ()) -> str:
    """Allocate a clean, collision-free fake lab IPv4 address for a traffic source."""
    used = {str(ip).strip() for ip in occupied if ip}
    v = vid if isinstance(vid, int) and 1 <= vid <= 4094 else 1
    if v <= 254:
        b, c = 10, v
    else:
        offset = v - 255
        b, c = 11 + offset // 250, 1 + offset % 250
    host_order = list(range(10, 255)) + list(range(2, 10))
    for step in range(4096):
        cur_b = b + (c + step - 1) // 254
        cur_c = 1 + (c + step - 1) % 254
        if cur_b > 254:
            cur_b = 10 + (cur_b - 10) % 245
        for host in host_order:
            candidate = f"10.{cur_b}.{cur_c}.{host}"
            if candidate not in used:
                return candidate
    raise RuntimeError("Could not allocate a non-colliding lab IPv4 address")


def copy_vlans(src_cfg: Configuration, dst_cfg: Configuration) -> dict[int, Vlan]:
    """Merge VLAN definitions from src_cfg onto dst_cfg safely.

    Preserves default VLAN 1, existing destination-only VLANs (so port assignments
    and legacy_vlan never break), and destination SVI IPs (never cloning conflicting
    L3 SVI IPs from src_cfg onto dst_cfg).
    """
    merged: dict[int, Vlan] = {vid: v.model_copy(deep=True) for vid, v in dst_cfg.vlans.items()}
    used_fdbs = {v.fdb_id for v in merged.values()}

    def next_free_fdb(preferred: int, vid: int) -> int:
        if preferred not in used_fdbs:
            used_fdbs.add(preferred)
            return preferred
        candidate = 1000 + vid
        while candidate in used_fdbs:
            candidate += 1
        used_fdbs.add(candidate)
        return candidate

    for vid, src_v in sorted(src_cfg.vlans.items()):
        if vid in merged:
            existing = merged[vid]
            merged[vid] = Vlan(vid=vid, name=src_v.name, fdb_id=existing.fdb_id, svi_ip=existing.svi_ip)
        else:
            merged[vid] = Vlan(vid=vid, name=src_v.name, fdb_id=next_free_fdb(src_v.fdb_id, vid), svi_ip=None)
    return merged


def initial_configuration(port_count: int = 24) -> Configuration:
    switch = Switch(port_count=port_count, next_bridge_port=port_count+1, next_if_index=101+port_count)
    ports = [Port(bridge_port=n, if_index=100+n, name=f"Ethernet{n}") for n in range(1, port_count+1)]
    return Configuration(switch=switch, ports={p.id: p for p in ports})
