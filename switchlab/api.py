import asyncio
from bisect import bisect_right
import contextlib
import copy
import json
import os
import secrets
import sys
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette._utils import get_route_path
from cryptography.fernet import Fernet
from pydantic import Field, ValidationError, create_model, model_validator

from .engine import CommandError
from .adcs_ldap import format_kb5014754_sid_uri, lookup_ad_subject_dn_sync
from .adcs_rpc import (
    AdcsRpcConfig,
    AdcsRpcError,
    fetch_issued as adcs_rpc_fetch_issued,
    parse_adcs_rpc_host_port,
    submit_csr as adcs_rpc_submit_csr,
    test_connection as adcs_rpc_test_connection,
)
from .certsrv import (
    CertSrvConfig,
    CertSrvError,
    fetch_issued_certificate as certsrv_fetch_issued,
    normalize_certsrv_url,
    normalize_template_name,
    submit_csr as certsrv_submit_csr,
    test_connection as certsrv_test_connection,
)
from .csr import generate_csr, private_key_spki, validate_csr_parameters
from .models import CertificateAuthority, Credential, CredentialAuth, AccessGroup, PollingAccess, WritingAccess, Endpoint, Link, LldpTxTlvs, Port, Record, SnmpSettings, Source, StaticArpEntry, Switch, Target, View, RadiusSettings, RadiusServer, RadiusMaterial, SupplicantProfile, SupplicantTemplate, AccountingSettings, DynamicSettings, DynamicSender, effective_management_ip, resolve_lldp_port_desc, resolve_lldp_port_id
from .common import fixed_port, require
from .storage import Store, StorageFault, RollbackFailed, CommitUncertain
from .management import Management, RoutePermissions, ROLE_PERMISSIONS, ACTION_PERMISSIONS, PUBLIC_ROUTES, ViewerConflict, SessionCapacity
from .topology import LAB_MATERIAL_LIMIT, Topology


class Revision(Record):
    expected_revision: int | None = Field(default=None, ge=0)
    expected_configuration_revision: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def revision_required(self):
        if self.expected_revision is None and self.expected_configuration_revision is None:
            raise ValueError("Supply expected_revision or expected_configuration_revision")
        return self


class Advance(Revision):
    duration_ms: int = Field(gt=0, le=86400000)


class Attachment(Revision):
    port_id: str


class Clone(Revision):
    preserve_macs: bool = False
    name: str | None = None


class Sources(Revision):
    sources: list[Source] = Field(max_length=4096)


class Clear(Revision):
    port_id: str | None = None
    vid: int | None = Field(default=None, ge=1, le=4094)


class VlanCreate(Revision):
    vid: int = Field(ge=1, le=4094)
    name: str = ""
    fdb_id: int | None = Field(default=None, ge=1, le=4294967295)
    svi_ip: str | None = None


class VlanEdit(Revision):
    name: str | None = None
    svi_ip: str | None = None

    @model_validator(mode="after")
    def at_least_one_field(self):
        if "name" not in self.model_fields_set and "svi_ip" not in self.model_fields_set:
            raise ValueError("Supply name or svi_ip to update")
        return self


class StaticArpWrite(StaticArpEntry, Revision):
    pass


class Import(Revision):
    scenario: dict[str, Any]


class Login(Record):
    password: str = Field(min_length=1, max_length=1024, repr=False)


class SignIn(Login):
    provider: Literal["local-admin", "local-viewer"] = "local-admin"


class ViewerWrite(Record):
    expected_generation: int = Field(ge=0, strict=True)
    enabled: bool = Field(strict=True)
    password: str | None = Field(default=None, min_length=1, max_length=1024, repr=False)

    @model_validator(mode="after")
    def password_not_null(self):
        if "password" in self.model_fields_set and self.password is None:
            raise ValueError("Omit password to keep the existing credential")
        return self


def patch_model(name, model, fields):
    return create_model(name, __base__=Revision, **{k: (model.model_fields[k].annotation | None, None) for k in fields})


LldpTxTlvsPatch = create_model(
    "LldpTxTlvsPatch",
    __base__=Record,
    **{k: (bool | None, None) for k in LldpTxTlvs.model_fields},
)
PortCreate = patch_model("PortCreate", Port, ["name", "speed", "mtu"])
_PORT_PATCH_FIELDS = [k for k in Port.model_fields if k not in ("id", "bridge_port", "if_index", "lldp_tx_tlvs")]
PortPatch = create_model(
    "PortPatch",
    __base__=Revision,
    **{k: (Port.model_fields[k].annotation | None, None) for k in _PORT_PATCH_FIELDS},
    lldp_tx_tlvs=(LldpTxTlvsPatch | None, None),
)
_BULK_PORT_FIELDS = [
    k for k in Port.model_fields
    if k not in ("id", "name", "alias", "bridge_port", "if_index", "lldp_port_id_override", "lldp_port_desc_override", "lldp_tx_tlvs")
]
PortBulkPatch = create_model(
    "PortBulkPatch",
    __base__=Revision,
    port_ids=(list[str], Field(min_length=1, max_length=512)),
    **{k: (Port.model_fields[k].annotation | None, None) for k in _BULK_PORT_FIELDS},
    lldp_tx_tlvs=(LldpTxTlvsPatch | None, None),
)
EndpointPatch = patch_model("EndpointPatch", Endpoint, ["name", "metadata", "active", "sources"])
SwitchPatch = patch_model("SwitchPatch", Switch, [k for k in Switch.model_fields if k not in ("id", "port_count", "next_bridge_port", "next_if_index", "powered_on")])
SnmpPatch = patch_model("SnmpPatch", SnmpSettings, list(SnmpSettings.model_fields))
class EndpointCreate(Endpoint, Revision):
    pass
# Credential updates merge write-only keys; validation occurs after merging in the engine.
PollingPatch = create_model("PollingPatch", __base__=Record, **{
    k: (PollingAccess.model_fields[k].annotation | None, None) for k in PollingAccess.model_fields
})
WritingPatch = create_model("WritingPatch", __base__=Record, **{
    k: (WritingAccess.model_fields[k].annotation | None, None) for k in WritingAccess.model_fields
})
CredentialWrite = create_model("CredentialWrite",
    __base__=patch_model("CredentialFields", Credential, list(Credential.model_fields)),
    polling=(PollingPatch | None, None), writing=(WritingPatch | None, None),
    group_id=(str | None, None), access_transfer=(Literal["keep", "none"] | None, None))
GroupWrite = create_model("GroupWrite",
    __base__=patch_model("GroupFields", AccessGroup, list(AccessGroup.model_fields)),
    polling=(PollingPatch | None, None), writing=(WritingPatch | None, None))
class ViewWrite(View, Revision):
    pass

class TargetWrite(Target, Revision):
    credential_id: str | None = None
    new_credential: CredentialAuth | None = None

    @model_validator(mode="after")
    def credential_choice(self):
        if (self.credential_id is None) == (self.new_credential is None):
            raise ValueError("Select an existing credential or create one, not both")
        return self


RadiusSettingsWrite = patch_model("RadiusSettingsWrite", RadiusSettings, [name for name in RadiusSettings.model_fields if name not in ("servers", "materials", "templates", "certificate_authorities", "accounting", "dynamic_authorization")])
RadiusServerWrite = create_model("RadiusServerWrite", __base__=patch_model("RadiusServerFields", RadiusServer, list(RadiusServer.model_fields)),
    position=(int | None, Field(default=None, ge=0, le=15)))
AccountingSettingsWrite = patch_model("AccountingSettingsWrite", AccountingSettings, [name for name in AccountingSettings.model_fields if name != "targets"])
DynamicSettingsWrite = patch_model("DynamicSettingsWrite", DynamicSettings, [name for name in DynamicSettings.model_fields if name != "senders"])
DynamicSenderWrite = patch_model("DynamicSenderWrite", DynamicSender, list(DynamicSender.model_fields))
RadiusMaterialWrite = patch_model("RadiusMaterialWrite", RadiusMaterial, list(RadiusMaterial.model_fields))
CertificateAuthorityWrite = create_model(
    "CertificateAuthorityWrite",
    __base__=patch_model("CertificateAuthorityFields", CertificateAuthority, list(CertificateAuthority.model_fields)),
    clear_password=(bool | None, None),
)


class CertificateAuthorityTest(Record):
    ca_id: str | None = Field(default=None, max_length=128)
    label: str | None = Field(default=None, max_length=80)
    kind: Literal["adcs_certsrv", "adcs_rpc"] | None = None
    url: str | None = Field(default=None, max_length=512)
    auth_mode: Literal["ntlm", "basic"] | None = None
    username: str | None = Field(default=None, max_length=256)
    password: str | None = Field(default=None, max_length=1024, repr=False)
    default_template: str | None = Field(default=None, max_length=128)
    tls_verify: Literal["system", "trust_bundle", "insecure", "none"] | None = None
    tls_trust_id: str | None = Field(default=None, max_length=128)
    timeout_seconds: float | None = Field(default=None, ge=3.0, le=60.0, allow_inf_nan=False)
    ca_name: str | None = Field(default=None, max_length=128)
    ldap_host: str | None = Field(default=None, max_length=256)
    ldap_port: int | None = Field(default=None, ge=1, le=65535)
    ldap_transport: Literal["sasl", "ldaps", "starttls"] | None = None
    import_trust_bundle: bool = False
    trust_bundle_label: str | None = Field(default=None, max_length=80)
    expected_revision: int | None = Field(default=None, ge=0)
    expected_configuration_revision: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def target_present(self):
        if not (self.ca_id and self.ca_id.strip()) and not (self.url and self.url.strip()):
            raise ValueError("Supply ca_id or url to test a certificate authority")
        if self.import_trust_bundle and self.expected_revision is None and self.expected_configuration_revision is None:
            raise ValueError("Supply expected_revision or expected_configuration_revision when importing a CA trust bundle")
        return self


class RadiusMaterialCsrCreate(Revision):
    label: str = Field(min_length=1, max_length=80)
    common_name: str = Field(default="", max_length=64)
    key_type: Literal["rsa2048", "rsa3072", "ec256"] = "rsa2048"
    dns_names: list[str] | str | None = None
    uri_sans: list[str] | str | None = None
    upn: str | None = Field(default=None, max_length=256)
    email: str | None = Field(default=None, max_length=254)
    organization: str | None = Field(default=None, max_length=64)
    organizational_unit: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=2)
    subject_dn: str | None = Field(default=None, max_length=512)
    endpoint_id: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def valid_csr_request(self):
        self.label = self.label.strip()
        if not self.label:
            raise ValueError("Label is required")
        params = validate_csr_parameters(
            common_name=self.common_name,
            key_type=self.key_type,
            dns_names=self.dns_names,
            uri_sans=self.uri_sans,
            upn=self.upn,
            email=self.email,
            organization=self.organization,
            organizational_unit=self.organizational_unit,
            country=self.country,
            subject_dn=self.subject_dn,
        )
        self.common_name = params.common_name
        self.dns_names = list(params.dns_names)
        self.uri_sans = list(params.uri_sans)
        self.upn = params.upn
        self.email = params.email
        self.organization = params.organization
        self.organizational_unit = params.organizational_unit
        self.country = params.country
        self.subject_dn = params.subject_dn
        if self.endpoint_id is not None:
            cleaned = self.endpoint_id.strip()
            self.endpoint_id = cleaned or None
        return self


class RadiusMaterialCompleteCsr(Revision):
    certificate: str | None = Field(default=None, max_length=262144, repr=False)
    certificate_der: str | None = Field(default=None, max_length=360000, repr=False)

    @model_validator(mode="after")
    def one_certificate_source(self):
        has_pem = bool(self.certificate and self.certificate.strip())
        has_der = bool(self.certificate_der and self.certificate_der.strip())
        if has_pem == has_der:
            raise ValueError("Supply either a PEM certificate or an uploaded DER/PEM/PKCS#7 certificate file")
        return self


def _clean_override_username(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Username cannot contain control characters")
    return cleaned


class RadiusMaterialEnrollCreate(RadiusMaterialCsrCreate):
    ca_id: str = Field(min_length=1, max_length=128)
    template: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=255, repr=False)
    password: str | None = Field(default=None, max_length=1024, repr=False)
    auto_ad_subject_dn: bool = True

    @model_validator(mode="after")
    def valid_enroll_create(self):
        self.ca_id = self.ca_id.strip()
        if not self.ca_id:
            raise ValueError("Select a certificate authority")
        self.template = normalize_template_name(self.template)
        self.username = _clean_override_username(self.username)
        if self.password == "":
            self.password = None
        return self


class RadiusMaterialEnrollExisting(Revision):
    ca_id: str = Field(min_length=1, max_length=128)
    template: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=255, repr=False)
    password: str | None = Field(default=None, max_length=1024, repr=False)

    @model_validator(mode="after")
    def valid_enroll_existing(self):
        self.ca_id = self.ca_id.strip()
        if not self.ca_id:
            raise ValueError("Select a certificate authority")
        self.template = normalize_template_name(self.template)
        self.username = _clean_override_username(self.username)
        if self.password == "":
            self.password = None
        return self


class RadiusMaterialCheckEnrollment(Revision):
    ca_id: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=255, repr=False)
    password: str | None = Field(default=None, max_length=1024, repr=False)

    @model_validator(mode="after")
    def valid_check_enrollment(self):
        if self.ca_id is not None:
            self.ca_id = self.ca_id.strip() or None
        self.username = _clean_override_username(self.username)
        if self.password == "":
            self.password = None
        return self


SupplicantPatch = create_model("SupplicantPatch", __base__=Record, **{
    name: (field.annotation | None, None) for name,field in SupplicantProfile.model_fields.items()})
RadiusTemplateWrite = create_model("RadiusTemplateWrite", __base__=Revision,
    id=(str | None, None), label=(str | None, None), profile=(SupplicantPatch | None, None))


class SourceSupplicantWrite(Revision):
    source_id: str
    profile: SupplicantPatch | None = None
    template_id: str | None = None
    restart: bool = False


class SourceAuthentication(Revision):
    source_id: str
    action: Literal["restart", "reauthenticate"]


class SessionAuthentication(Revision):
    action: Literal["restart", "reauthenticate"]


class SwitchCreate(Revision):
    id: str | None = None
    name: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=255)
    contact: str | None = Field(default=None, max_length=255)
    location: str | None = Field(default=None, max_length=255)
    base_mac: str | None = None
    management_ip: str | None = None
    lldp_enabled: bool = True
    port_count: int = Field(default=8, ge=0, le=256)
    sys_descr: str | None = Field(default=None, max_length=255)
    sys_object_id: str | None = None
    snmp_host: str | None = None
    snmp_port: int | None = Field(default=None, ge=1, le=65535)
    snmp_enabled: bool = False
    copy_snmp_access_from: str | None = None
    copy_radius_settings_from: str | None = None
    copy_vlans_from: str | None = None


class SwitchCopySettings(Revision):
    source_switch_id: str = Field(min_length=1, max_length=64)
    snmp: bool = False
    radius: bool = False
    vlans: bool = False

    @model_validator(mode="after")
    def at_least_one_group(self):
        if not (self.snmp or self.radius or self.vlans):
            raise ValueError("Choose SNMP access, RADIUS settings, VLANs, or a combination to copy")
        return self


class LinkCreate(Revision):
    id: str | None = None
    a_switch_id: str = Field(min_length=1, max_length=64)
    a_port_id: str = Field(min_length=1, max_length=128)
    b_switch_id: str = Field(min_length=1, max_length=64)
    b_port_id: str = Field(min_length=1, max_length=128)
    speed_mbps: int = Field(default=1000, ge=1, le=400000)
    admin_up: bool = True
    stp_blocked: bool = False
    label: str = Field(default="", max_length=128)
    admit_common_vlans: bool = False


class LinkPatch(Revision):
    admin_up: bool | None = None
    speed_mbps: int | None = Field(default=None, ge=1, le=400000)
    stp_blocked: bool | None = None
    label: str | None = Field(default=None, max_length=128)


def configuration_key(key_path, database):
    """The key that encrypts saved settings. A fresh installation gets one on first start;
    saved settings without their key stop startup, since a new key could not read them."""
    if key_path.is_file():
        return key_path.read_bytes().strip()
    if database.exists() and database.stat().st_size > 0:
        raise RuntimeError(f"Missing encryption key {key_path}. The saved data at {database} can only be read "
                           "with the key it was saved with; restore that key file and start again.")
    key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = Fernet.generate_key()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)
    print(f"Created encryption key {key_path}. Back it up separately from the data.", file=sys.stderr)
    return key


def create_app(store=None, configuration=None):
    buckets = defaultdict(deque)
    route_permissions = RoutePermissions()

    @asynccontextmanager
    async def lifespan(app):
        nonlocal store
        owned = store is None
        if store is None:
            database = os.environ.get("SWITCHLAB_DB", "data/switch.db")
            key = configuration_key(Path(os.environ.get("SWITCHLAB_KEY_FILE", "secrets/config.key")), Path(database))
            store = Store(database, key)
        task = None
        try:
            app.state.management = Management(store)
            app.state.topology = Topology(store, initial_config=configuration)
            if app.state.topology.startup_warning:
                app.state.startup_warning = app.state.topology.startup_warning
            await app.state.topology.initialize_runtime()
            app.state.background_error = None

            async def background():
                last = time.monotonic()
                last_bind_retry = last
                while True:
                    await asyncio.sleep(0.1)
                    now = time.monotonic()
                    elapsed = int((now-last)*1000)
                    last = now
                    try:
                        last_bind_retry = await app.state.topology.background_tick(elapsed, now, last_bind_retry)
                        app.state.background_error = None
                    except Exception:
                        # Visible diagnostic, no unhandled task death or leaked request data.
                        app.state.background_error = "Background work failed; check storage and use a smaller simulation step."

            task = asyncio.create_task(background())
            yield
        finally:
            # Every step runs even if an earlier one fails; the first failure is
            # raised afterwards so it stays visible, unless startup already failed.
            in_flight = sys.exc_info()[1]
            failures = []
            async def step(close):
                try:
                    result = close()
                    if asyncio.iscoroutine(result):
                        await result
                except Exception as error:
                    failures.append(error)
            async def stop_background():
                # A loop that already died reports its error here, like any other step.
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            if task is not None:
                await step(stop_background)
            if hasattr(app.state, "topology"):
                await app.state.topology.close_all(step)
            if hasattr(app.state, "management"):
                await step(app.state.management.close)
            if owned:
                await step(store.close)
                store = None
            if failures and in_flight is None:
                raise failures[0]

    def enforce(request, permission):
        manager = app.state.management
        session = manager.current(request.cookies.get("switchlab_session"))
        if session is None:
            raise HTTPException(401, "Sign in required")
        if not manager.permits(session, permission):
            raise HTTPException(403, "Permission denied")
        return session

    async def authorize(request: Request):
        path = get_route_path(request.scope)
        if path.startswith("/api/") and (request.method, path) not in PUBLIC_ROUTES:
            enforce(request, route_permissions.required(request.method, path))

    app = FastAPI(title="Switch Lab API", version="1.0.0", lifespan=lifespan,
                  dependencies=[Depends(authorize)])
    app.state.route_permissions = route_permissions

    @app.exception_handler(StorageFault)
    @app.exception_handler(RollbackFailed)
    @app.exception_handler(CommitUncertain)
    async def storage_error(request, exc):
        return JSONResponse({"detail": "Storage is faulted; this process serves its last confirmed snapshot. "
                             "Writes and trap sends require a successful restart from the saved database.",
                             "storage_status": app.state.topology.storage_status()}, status_code=503)

    @app.exception_handler(CommandError)
    async def command_error(request, exc):
        return JSONResponse({"detail": exc.message}, status_code=exc.status)

    @app.exception_handler(ValidationError)
    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Pydantic errors normally contain input values, which can include secrets.
        errors = [{"field": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.middleware("http")
    async def security(request, call_next):
        path = get_route_path(request.scope)
        if path.startswith("/api/"):
            if not hasattr(app.state, "topology"):
                return JSONResponse({"detail": "Initializing"}, 503)
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                try:
                    content_length = int(request.headers.get("content-length", "0"))
                except ValueError:
                    return JSONResponse({"detail": "Invalid Content-Length header"}, 400)
                if content_length > 8*1024*1024:
                    return JSONResponse({"detail": "Request body too large"}, 413)
                body = await request.body()
                if len(body) > 8*1024*1024:
                    return JSONResponse({"detail": "Request body too large"}, 413)
            now = time.monotonic()
            group = "auth" if path.startswith("/api/v1/auth/") else "api"
            bkey = (request.client.host if request.client else "local", group)
            bucket = buckets[bkey]
            while bucket and bucket[0] < now-60:
                bucket.popleft()
            if len(bucket) >= (20 if group == "auth" and request.method == "POST" else 6000):
                return JSONResponse({"detail": "Rate limit exceeded"}, 429)
            if request.method != "GET" or group != "auth":
                bucket.append(now)
            elif not bucket:
                buckets.pop(bkey, None)
            if len(buckets) > 1024:
                for stale in [k for k, q in list(buckets.items()) if not q or q[-1] < now - 60]:
                    buckets.pop(stale, None)
            if (request.method, path) not in PUBLIC_ROUTES:
                manager = app.state.management
                session = manager.current(request.cookies.get("switchlab_session"))
                if session is None:
                    return JSONResponse({"detail": "Sign in required"}, 401)
                if not manager.permits(session, route_permissions.required(request.method, path)):
                    return JSONResponse({"detail": "Permission denied"}, 403)
                if request.method not in ("GET", "HEAD", "OPTIONS"):
                    if not secrets.compare_digest(request.headers.get("x-csrf-token", ""), session.csrf):
                        return JSONResponse({"detail": "CSRF token required"}, 403)
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                origin = request.headers.get("origin")
                if origin and origin != str(request.base_url.replace(path="/")).rstrip("/"):
                    return JSONResponse({"detail": "Cross-origin write rejected"}, 403)
        response = await call_next(request)
        response.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
                                 "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
                                 "Cache-Control": "no-store" if path.startswith("/api/") else "no-cache"})
        return response

    @app.get("/healthz")
    async def health():
        return {"ready": hasattr(app.state, "topology")}

    @app.get("/api/v1/auth/status")
    async def auth_status(request: Request):
        manager = app.state.management
        session = manager.current(request.cookies.get("switchlab_session"))
        identity = session.public() if session else {"provider": None, "role": None, "permissions": []}
        return {"setup_required": not bool(store.administrator_hash()), "authenticated": session is not None,
                "csrf_token": session.csrf if session else None, "providers": manager.providers(), **identity}

    def issue_session(request, provider="local-admin", generation=0):
        try:
            token, session = app.state.management.issue(provider, generation, request.cookies.get("switchlab_session"))
        except SessionCapacity as exc:
            raise HTTPException(429, str(exc)) from None
        response = JSONResponse({"csrf_token": session.csrf, **session.public()})
        response.set_cookie("switchlab_session", token, httponly=True, secure=os.environ.get("SWITCHLAB_SECURE_COOKIES") == "1", samesite="strict", max_age=28800)
        return response

    @app.post("/api/v1/auth/setup")
    async def setup(body: Login, request: Request):
        if store.administrator_hash():
            raise HTTPException(409, "Administrator already configured")
        hashed = await app.state.management.hash_password(body.password)
        if not store.create_administrator(hashed):
            raise HTTPException(409, "Administrator already configured")
        return issue_session(request)

    @app.post("/api/v1/auth/login")
    async def login(body: SignIn, request: Request):
        generation = await app.state.management.authenticate(body.provider, body.password)
        if generation is None:
            raise HTTPException(401, "Invalid credentials")
        # No await between the final credential/generation check and issuance.
        return issue_session(request, body.provider, generation)

    route_permissions.add("POST", "/api/v1/auth/logout", "session:logout")
    @app.post("/api/v1/auth/logout")
    async def logout(request: Request):
        app.state.management.sessions.pop(request.cookies.get("switchlab_session"), None)
        response = JSONResponse({"signed_out": True})
        response.delete_cookie("switchlab_session")
        return response

    route_permissions.add("GET", "/api/v1/management/viewer", "security:write")
    @app.get("/api/v1/management/viewer")
    async def viewer_settings():
        return store.viewer_policy().public()

    route_permissions.add("PUT", "/api/v1/management/viewer", "security:write")
    @app.put("/api/v1/management/viewer")
    async def viewer_update(body: ViewerWrite, request: Request):
        hashed = await app.state.management.hash_password(body.password) if body.password is not None else None
        async with app.state.topology.io_lock:
            enforce(request, "security:write")
            try:
                result = store.configure_viewer(body.expected_generation, body.enabled, hashed)
            except ViewerConflict as exc:
                raise HTTPException(409, str(exc)) from None
            app.state.management.revoke_viewers()
        return result.public()

    _TOPOLOGY_AFFECTING_ACTIONS = frozenset({
        "switch-edit", "port-create", "port-delete", "port-edit", "port-bulk-edit",
        "vlan-create", "vlan-edit", "vlan-delete", "snmp-settings",
    })
    _CLOCK_ACTIONS = frozenset({"pause", "resume", "advance", "advance-cancel"})

    def mutation(method, path, model, action, transform=None):
        permission = ACTION_PERMISSIONS[action]
        route_permissions.add(method, "/api/v1"+path, permission)
        async def handler(request: Request, body):
            data = body.model_dump(exclude_unset=True)
            expected = data.pop("expected_revision", None)
            expected_config = data.pop("expected_configuration_revision", None)
            payload = transform(data, request.path_params) if transform else data
            topology = app.state.topology
            switch_id = request.query_params.get("switch_id") or None
            # The gate, reconfiguration and all send paths share this boundary.
            async with topology.io_lock:
                enforce(request, permission)
                idem_key = request.headers.get("idempotency-key")
                if action in _CLOCK_ACTIONS:
                    result = await topology.execute_clock(action, payload, expected, idem_key, expected_config)
                    await topology.reconcile_all_adapters()
                elif action in Topology.CATALOG_ACTIONS:
                    result = await topology.execute_catalog(action, payload, expected, idem_key, expected_config)
                elif action == "import":
                    result = await topology.import_scenario(payload, expected=expected, key=idem_key, expected_config=expected_config)
                elif action == "detach":
                    result = await topology.execute_mutation(switch_id, action, payload, expected, idem_key, expected_config)
                else:
                    sid = topology.resolve_switch_id(switch_id)
                    eng = topology.engines[sid]
                    adapter = topology.adapters[sid]
                    if action == "reboot":
                        result = await topology.reboot_switch(sid, expected, idem_key, expected_config)
                    elif action == "shutdown":
                        result = await topology.shutdown_switch(sid, expected, idem_key, expected_config)
                    elif action == "power-on":
                        result = await topology.power_on_switch(sid, expected, idem_key, expected_config)
                    else:
                        result = await topology.execute_mutation(sid, action, payload, expected, idem_key, expected_config)
                        if action in _TOPOLOGY_AFFECTING_ACTIONS:
                            await topology.reconcile_topology()
                        await adapter._reconcile()
                        await eng.dynamic.reconcile()
                        topology._sync_revisions_from(eng)
            # Reconciliation may commit coldStart; return the current write revision.
            response = {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}
            if action == "advance" and response.get("advance", {}).get("status") == "waiting":
                return JSONResponse(response, status_code=202)
            return response
        handler.__annotations__["body"] = model
        handler.__name__ = action + "_" + method + "_" + path.replace("/", "_")
        app.add_api_route("/api/v1"+path, handler, methods=[method], tags=[path.split("/")[1]])

    mutation("PATCH", "/radius/settings", RadiusSettingsWrite, "radius-settings")
    mutation("PATCH", "/radius/dynamic", DynamicSettingsWrite, "dynamic-settings")
    mutation("POST", "/radius/dynamic/senders", DynamicSenderWrite, "dynamic-sender-save")
    mutation("DELETE", "/radius/dynamic/senders/{id}", Revision, "dynamic-sender-delete", lambda d,p: {"id":p["id"]})
    mutation("PATCH", "/radius/accounting", AccountingSettingsWrite, "accounting-settings")
    mutation("POST", "/radius/accounting/targets", RadiusServerWrite, "accounting-target-save")
    mutation("DELETE", "/radius/accounting/targets/{id}", Revision, "accounting-target-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/radius/sessions/{id}", SessionAuthentication, "radius-session-action", lambda d,p: {"id":p["id"], **d})
    mutation("POST", "/radius/servers", RadiusServerWrite, "radius-server-save")
    mutation("DELETE", "/radius/servers/{id}", Revision, "radius-server-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/radius/materials", RadiusMaterialWrite, "radius-material-save")
    mutation("POST", "/radius/materials/{id}/certificate", RadiusMaterialCompleteCsr, "radius-material-complete-csr", lambda d, p: {"id": p["id"], **d})
    mutation("DELETE", "/radius/materials/{id}", Revision, "radius-material-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/radius/cas", CertificateAuthorityWrite, "ca-save")
    mutation("DELETE", "/radius/cas/{id}", Revision, "ca-delete", lambda d, p: {"id": p["id"]})

    def _resolve_ca_runtime_config(
        topology: Topology,
        *,
        ca: CertificateAuthority,
        override_username: str | None = None,
        override_password: str | None = None,
    ) -> CertSrvConfig | AdcsRpcConfig:
        clean_override_user = (override_username or "").strip() or None
        is_different_account = (
            clean_override_user is not None
            and clean_override_user.lower() != ca.username.strip().lower()
        )
        # Security invariant: never pair the CA profile's saved service-account password
        # with a different username.
        if is_different_account and not override_password:
            raise HTTPException(
                422,
                "Password is required when enrolling as a different AD account",
            )
        username = clean_override_user if clean_override_user else ca.username
        password = override_password if override_password else (None if is_different_account else ca.password)
        if not password:
            raise HTTPException(
                422,
                "CA password is required (enter a one-shot password or save one in the CA profile)",
            )
        trust_pem: str | None = None
        if ca.tls_verify == "trust_bundle":
            trust = topology.materials.get(ca.tls_trust_id or "")
            if trust is None or trust.kind != "ca" or not trust.certificate:
                raise HTTPException(422, "Configured TLS trust bundle was not found")
            trust_pem = trust.certificate
        if ca.kind == "adcs_rpc":
            host, port = parse_adcs_rpc_host_port(ca.url)
            return AdcsRpcConfig(
                host=host,
                port=port,
                username=username,
                password=password,
                ca_name=ca.ca_name,
                ldap_host=ca.ldap_host,
                ldap_port=ca.ldap_port,
                ldap_transport=ca.ldap_transport or "sasl",
                tls_verify=ca.tls_verify,
                tls_trust_pem=trust_pem,
                timeout_seconds=ca.timeout_seconds,
            )
        return CertSrvConfig(
            url=ca.url,
            auth_mode=ca.auth_mode,
            username=username,
            password=password,
            tls_verify=ca.tls_verify,
            tls_trust_pem=trust_pem,
            timeout_seconds=ca.timeout_seconds,
        )

    route_permissions.add("POST", "/api/v1/radius/cas/test", ACTION_PERMISSIONS["ca-test"])
    @app.post("/api/v1/radius/cas/test", tags=["radius"])
    async def test_certificate_authority(request: Request, body: CertificateAuthorityTest):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["ca-test"])
            if body.import_trust_bundle:
                topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            saved = topology.certificate_authorities.get(body.ca_id) if body.ca_id else None
            if body.ca_id and saved is None:
                raise HTTPException(404, "Certificate authority not found")
            merged = saved.model_dump() if saved else {}
            draft = body.model_dump(
                exclude_unset=True,
                exclude={"ca_id", "import_trust_bundle", "trust_bundle_label", "expected_revision", "expected_configuration_revision"},
            )
            if draft.get("password") in (None, ""):
                draft.pop("password", None)
            if draft.get("ldap_transport") == "sasl" and "tls_verify" not in draft:
                draft["tls_verify"] = "none"
                draft["tls_trust_id"] = None
            if draft.get("kind") == "adcs_rpc" and merged.get("kind") != "adcs_rpc" and "auth_mode" not in draft:
                draft["auth_mode"] = "ntlm"
            merged.update(draft)
            if not merged.get("label"):
                merged["label"] = "Certificate Authority"
            try:
                ca_obj = CertificateAuthority.model_validate(merged)
            except ValidationError:
                raise
            runtime_cfg = _resolve_ca_runtime_config(topology, ca=ca_obj, override_password=body.password)
            desired_label = (body.trust_bundle_label or "").strip() or f"{ca_obj.label} CA"
            if len(desired_label) > 80:
                desired_label = desired_label[:80]

        try:
            if isinstance(runtime_cfg, AdcsRpcConfig):
                discovery = await adcs_rpc_test_connection(runtime_cfg)
            else:
                discovery = await certsrv_test_connection(runtime_cfg)
        except (CertSrvError, AdcsRpcError) as exc:
            raise HTTPException(502, exc.message) from None

        def _serialize_template(t) -> dict[str, Any]:
            item: dict[str, Any] = {"id": t.id, "name": t.name, "display_name": t.display_name}
            if t.schema_version is not None:
                item["schema_version"] = t.schema_version
            if t.enrollee_supplies_subject is not None:
                item["enrollee_supplies_subject"] = t.enrollee_supplies_subject
            if t.client_auth is not None:
                item["client_auth"] = t.client_auth
            if t.requires_manager_approval is not None:
                item["requires_manager_approval"] = t.requires_manager_approval
            return item

        response: dict[str, Any] = {
            "ok": True,
            "kind": ca_obj.kind,
            "ca_type": discovery.ca_type,
            "ad_domain": discovery.ad_domain,
            "templates": [_serialize_template(t) for t in discovery.templates],
            "ca_certificate": discovery.ca_certificate_summary,
            "tls_peer": (
                {
                    "subject": discovery.tls_peer.subject,
                    "issuer": discovery.tls_peer.issuer,
                    "san_dns": discovery.tls_peer.san_dns,
                    "san_ips": discovery.tls_peer.san_ips,
                    "self_signed": discovery.tls_peer.self_signed,
                    "issued_by_ca": discovery.tls_peer.issued_by_ca,
                    "matches_host": discovery.tls_peer.matches_host,
                }
                if discovery.tls_peer is not None
                else None
            ),
            "discovered_cas": discovery.discovered_cas,
            "resolved_ca_name": discovery.resolved_ca_name,
            "rpc_reachable": discovery.rpc_reachable,
            "revision": topology.revision,
            "configuration_revision": topology.configuration_revision,
        }

        if body.import_trust_bundle:
            if not discovery.ca_certificate_pem:
                raise HTTPException(502, "Connected to CA, but its CA certificate chain could not be downloaded.")
            async with topology.io_lock:
                enforce(request, ACTION_PERMISSIONS["ca-test"])
                existing = next(
                    (
                        mat
                        for mat in topology.materials.values()
                        if mat.kind == "ca" and mat.certificate == discovery.ca_certificate_pem
                    ),
                    None,
                )
                if existing is not None:
                    topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
                    response["imported_material"] = {
                        "id": existing.id,
                        "label": existing.label,
                        "created": False,
                        "chain_length": discovery.ca_certificate_summary["chain_length"] if discovery.ca_certificate_summary else 1,
                    }
                else:
                    saved_mat = await topology.execute_catalog(
                        "radius-material-save",
                        {
                            "kind": "ca",
                            "label": desired_label,
                            "certificate": discovery.ca_certificate_pem,
                        },
                        body.expected_revision,
                        request.headers.get("idempotency-key"),
                        body.expected_configuration_revision,
                    )
                    response["imported_material"] = {
                        "id": saved_mat["id"],
                        "label": desired_label,
                        "created": True,
                        "chain_length": discovery.ca_certificate_summary["chain_length"] if discovery.ca_certificate_summary else 1,
                    }
            response["revision"] = topology.revision
            response["configuration_revision"] = topology.configuration_revision

        return response

    route_permissions.add("POST", "/api/v1/radius/materials/csr", ACTION_PERMISSIONS["radius-material-csr"])
    @app.post("/api/v1/radius/materials/csr", tags=["radius"])
    async def create_radius_material_csr(request: Request, body: RadiusMaterialCsrCreate):
        topology = app.state.topology
        params = validate_csr_parameters(
            common_name=body.common_name,
            key_type=body.key_type,
            dns_names=body.dns_names,
            uri_sans=body.uri_sans,
            upn=body.upn,
            email=body.email,
            organization=body.organization,
            organizational_unit=body.organizational_unit,
            country=body.country,
            subject_dn=body.subject_dn,
        )
        generated = await asyncio.to_thread(generate_csr, params)
        payload = {
            "label": body.label,
            "private_key": generated.private_key_pem,
            "csr": generated.csr_pem,
            "csr_subject": generated.subject,
            "key_type": generated.key_type,
            "endpoint_id": body.endpoint_id,
        }
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-csr"])
            result = await topology.execute_catalog(
                "radius-material-csr",
                payload,
                body.expected_revision,
                request.headers.get("idempotency-key"),
                body.expected_configuration_revision,
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/radius/materials/enroll", ACTION_PERMISSIONS["radius-material-enroll-csr"])
    @app.post("/api/v1/radius/materials/enroll", tags=["radius"])
    async def create_and_enroll_radius_material(request: Request, body: RadiusMaterialEnrollCreate):
        topology = app.state.topology
        params = validate_csr_parameters(
            common_name=body.common_name,
            key_type=body.key_type,
            dns_names=body.dns_names,
            uri_sans=body.uri_sans,
            upn=body.upn,
            email=body.email,
            organization=body.organization,
            organizational_unit=body.organizational_unit,
            country=body.country,
            subject_dn=body.subject_dn,
        )
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-enroll-csr"])
            topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            ca = topology.certificate_authorities.get(body.ca_id)
            if ca is None:
                raise HTTPException(404, "Certificate authority not found")
            if len(topology.materials) >= LAB_MATERIAL_LIMIT:
                raise HTTPException(422, f"At most {LAB_MATERIAL_LIMIT} RADIUS materials")
            enrolling_as_override = bool(
                body.username and body.username.strip().lower() != ca.username.strip().lower()
            )
            runtime_cfg = _resolve_ca_runtime_config(
                topology,
                ca=ca,
                override_username=body.username,
                override_password=body.password,
            )
            effective_template = body.template or ca.default_template

        if (
            isinstance(runtime_cfg, AdcsRpcConfig)
            and not params.subject_dn
            and body.auto_ad_subject_dn
            and not enrolling_as_override
        ):
            try:
                ad_subject = await asyncio.to_thread(
                    lookup_ad_subject_dn_sync,
                    runtime_cfg.effective_ldap_config(),
                    common_name=params.common_name,
                    upn=params.upn,
                    dns_names=params.dns_names,
                    email=params.email,
                )
            except Exception:
                ad_subject = None
            if ad_subject is not None:
                next_uris = list(params.uri_sans)
                if ad_subject.object_sid:
                    sid_uri = format_kb5014754_sid_uri(ad_subject.object_sid)
                    if sid_uri not in next_uris:
                        next_uris.append(sid_uri)
                try:
                    params = replace(
                        params,
                        subject_dn=ad_subject.distinguished_name,
                        uri_sans=tuple(next_uris),
                    )
                except ValueError:
                    pass

        generated = await asyncio.to_thread(generate_csr, params)
        key_spki = private_key_spki(generated.private_key_pem)
        try:
            if isinstance(runtime_cfg, AdcsRpcConfig):
                outcome = await adcs_rpc_submit_csr(
                    runtime_cfg,
                    generated.csr_pem,
                    template=effective_template,
                    expected_public_key_spki=key_spki,
                )
            else:
                outcome = await certsrv_submit_csr(
                    runtime_cfg,
                    generated.csr_pem,
                    template=effective_template,
                    expected_public_key_spki=key_spki,
                )
        except (CertSrvError, AdcsRpcError) as exc:
            raise HTTPException(502, exc.message) from None

        payload: dict[str, Any] = {
            "outcome": outcome.status,
            "label": body.label,
            "private_key": generated.private_key_pem,
            "csr": generated.csr_pem,
            "csr_subject": generated.subject,
            "key_type": generated.key_type,
            "endpoint_id": body.endpoint_id,
            "request_id": outcome.request_id,
            "enrolling_as_override": enrolling_as_override,
        }
        if outcome.status == "issued":
            payload["certificate"] = outcome.certificate_pem
        else:
            payload["enrollment_ca_id"] = ca.id
            payload["enrollment_request_id"] = outcome.request_id
            payload["enrollment_template"] = effective_template

        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-enroll-csr"])
            result = await topology.execute_catalog(
                "radius-material-enroll-csr",
                payload,
                body.expected_revision,
                request.headers.get("idempotency-key"),
                body.expected_configuration_revision,
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/radius/materials/{id}/enroll", ACTION_PERMISSIONS["radius-material-enroll-csr"])
    @app.post("/api/v1/radius/materials/{id}/enroll", tags=["radius"])
    async def enroll_existing_radius_material_csr(id: str, request: Request, body: RadiusMaterialEnrollExisting):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-enroll-csr"])
            topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            mat = topology.materials.get(id)
            if mat is None:
                raise HTTPException(404, "Resource not found")
            if mat.kind != "client" or not mat.csr or mat.certificate or not mat.private_key:
                raise HTTPException(422, "Only pending client CSRs can be enrolled with a CA")
            ca = topology.certificate_authorities.get(body.ca_id)
            if ca is None:
                raise HTTPException(404, "Certificate authority not found")
            enrolling_as_override = bool(
                body.username and body.username.strip().lower() != ca.username.strip().lower()
            )
            runtime_cfg = _resolve_ca_runtime_config(
                topology,
                ca=ca,
                override_username=body.username,
                override_password=body.password,
            )
            effective_template = body.template or ca.default_template
            csr_pem = mat.csr
            try:
                key_spki = private_key_spki(mat.private_key, mat.key_password)
            except Exception:
                raise HTTPException(422, "Stored private key could not be loaded") from None

        try:
            if isinstance(runtime_cfg, AdcsRpcConfig):
                outcome = await adcs_rpc_submit_csr(
                    runtime_cfg,
                    csr_pem,
                    template=effective_template,
                    expected_public_key_spki=key_spki,
                )
            else:
                outcome = await certsrv_submit_csr(
                    runtime_cfg,
                    csr_pem,
                    template=effective_template,
                    expected_public_key_spki=key_spki,
                )
        except (CertSrvError, AdcsRpcError) as exc:
            raise HTTPException(502, exc.message) from None

        payload: dict[str, Any] = {
            "id": id,
            "outcome": outcome.status,
            "request_id": outcome.request_id,
            "enrolling_as_override": enrolling_as_override,
        }
        if outcome.status == "issued":
            payload["certificate"] = outcome.certificate_pem
        else:
            payload["enrollment_ca_id"] = ca.id
            payload["enrollment_request_id"] = outcome.request_id
            payload["enrollment_template"] = effective_template

        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-enroll-csr"])
            result = await topology.execute_catalog(
                "radius-material-enroll-csr",
                payload,
                body.expected_revision,
                request.headers.get("idempotency-key"),
                body.expected_configuration_revision,
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/radius/materials/{id}/check-enrollment", ACTION_PERMISSIONS["radius-material-check-enrollment"])
    @app.post("/api/v1/radius/materials/{id}/check-enrollment", tags=["radius"])
    async def check_radius_material_enrollment(id: str, request: Request, body: RadiusMaterialCheckEnrollment):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-check-enrollment"])
            topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            mat = topology.materials.get(id)
            if mat is None:
                raise HTTPException(404, "Resource not found")
            if mat.kind != "client" or not mat.csr or mat.certificate or not mat.private_key:
                raise HTTPException(422, "This record does not have a pending CSR")
            if not mat.enrollment_request_id:
                raise HTTPException(422, "This pending CSR does not have a CA request ID")
            ca_id = body.ca_id or mat.enrollment_ca_id
            if not ca_id:
                raise HTTPException(422, "Select a certificate authority to check this pending request")
            ca = topology.certificate_authorities.get(ca_id)
            if ca is None:
                raise HTTPException(404, "Certificate authority not found")
            enrolling_as_override = bool(
                body.username and body.username.strip().lower() != ca.username.strip().lower()
            )
            runtime_cfg = _resolve_ca_runtime_config(
                topology,
                ca=ca,
                override_username=body.username,
                override_password=body.password,
            )
            req_id = mat.enrollment_request_id
            try:
                key_spki = private_key_spki(mat.private_key, mat.key_password)
            except Exception:
                raise HTTPException(422, "Stored private key could not be loaded") from None

        try:
            if isinstance(runtime_cfg, AdcsRpcConfig):
                outcome = await adcs_rpc_fetch_issued(
                    runtime_cfg,
                    req_id,
                    expected_public_key_spki=key_spki,
                )
            else:
                outcome = await certsrv_fetch_issued(
                    runtime_cfg,
                    req_id,
                    expected_public_key_spki=key_spki,
                )
        except (CertSrvError, AdcsRpcError) as exc:
            raise HTTPException(502, exc.message) from None

        if outcome.status == "pending_approval":
            return {
                "id": id,
                "status": "pending_csr",
                "enrollment_status": "pending_approval",
                "enrollment_request_id": req_id,
                "revision": topology.revision,
                "configuration_revision": topology.configuration_revision,
            }

        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["radius-material-check-enrollment"])
            result = await topology.execute_catalog(
                "radius-material-check-enrollment",
                {
                    "id": id,
                    "certificate": outcome.certificate_pem,
                    "request_id": req_id,
                    "enrolling_as_override": enrolling_as_override,
                },
                body.expected_revision,
                request.headers.get("idempotency-key"),
                body.expected_configuration_revision,
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}
    mutation("POST", "/radius/templates", RadiusTemplateWrite, "radius-template-save")
    mutation("DELETE", "/radius/templates/{id}", Revision, "radius-template-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/endpoints/{id}/supplicant", SourceSupplicantWrite, "source-supplicant-save", lambda d,p: {"id":p["id"], **d})
    mutation("POST", "/endpoints/{id}/authentication", SourceAuthentication, "source-authentication", lambda d,p: {"id":p["id"], **d})
    mutation("PATCH", "/switch", SwitchPatch, "switch-edit")
    mutation("POST", "/ports", PortCreate, "port-create")
    mutation("POST", "/ports/bulk", PortBulkPatch, "port-bulk-edit", lambda d, _: {"port_ids": d.pop("port_ids"), "patch": d})
    mutation("DELETE", "/ports/{id}", Revision, "port-delete", lambda d,p: {"id":p["id"]})
    mutation("PATCH", "/ports/{id}", PortPatch, "port-edit", lambda d,p: {"id":p["id"], "patch":d})
    mutation("POST", "/endpoints", EndpointCreate, "endpoint-create")
    mutation("PATCH", "/endpoints/{id}", EndpointPatch, "endpoint-edit", lambda d,p: {"id":p["id"], "patch":d})
    mutation("DELETE", "/endpoints/{id}", Revision, "endpoint-delete", lambda d,p: p)
    mutation("PUT", "/endpoints/{id}/sources", Sources, "endpoint-edit", lambda d,p: {"id":p["id"], "patch":d})
    mutation("PUT", "/endpoints/{id}/attachment", Attachment, "attach", lambda d,p: {**d, **p})
    mutation("DELETE", "/endpoints/{id}/attachment", Revision, "detach", lambda d,p: p)
    mutation("POST", "/endpoints/{id}/clone", Clone, "endpoint-clone", lambda d,p: {**d, **p})
    mutation("POST", "/vlans", VlanCreate, "vlan-create", lambda d,p: {k:v for k,v in d.items() if v is not None})
    mutation("PATCH", "/vlans/{vid}", VlanEdit, "vlan-edit", lambda d,p: {**d, "vid":int(p["vid"])})
    mutation("DELETE", "/vlans/{vid}", Revision, "vlan-delete", lambda d,p: {"vid":int(p["vid"])})
    mutation("POST", "/fdb/clear", Clear, "clear")
    mutation("POST", "/arp/clear", Clear, "arp-clear")
    mutation("POST", "/arp/static", StaticArpWrite, "arp-static-save")
    mutation("DELETE", "/arp/static/{id}", Revision, "arp-static-delete", lambda d, p: {"id": p["id"]})
    for action in ("pause", "resume"):
        mutation("POST", "/clock/"+action, Revision, action)
    mutation("POST", "/clock/advance", Advance, "advance")
    mutation("POST", "/clock/advance/{id}/cancel", Revision, "advance-cancel", lambda d,p: {"id":p["id"]})
    mutation("POST", "/switch/save", Revision, "save-startup")
    mutation("POST", "/switch/reboot", Revision, "reboot")
    mutation("POST", "/switch/shutdown", Revision, "shutdown")
    mutation("POST", "/switch/power-on", Revision, "power-on")
    mutation("PATCH", "/snmp/settings", SnmpPatch, "snmp-settings")
    for route, model, prefix in (("snmp/credentials", CredentialWrite, "credential"), ("snmp/groups", GroupWrite, "group"), ("snmp/views", ViewWrite, "view"), ("notifications/targets", TargetWrite, "target")):
        mutation("POST", "/"+route, model, prefix+"-save")
        mutation("PUT", "/"+route+"/{id}", model, prefix+"-save", lambda d,p: {**d, **p})
        mutation("DELETE", "/"+route+"/{id}", Revision, prefix+"-delete", lambda d,p: p)
    mutation("POST", "/notifications/targets/{id}/test", Revision, "test-notification", lambda d,p: {"target_id":p["id"]})
    mutation("POST", "/scenarios/import", Import, "import", lambda d,p: d["scenario"])

    def _switch_state_response(switch_id: str | None = None):
        topology = app.state.topology
        sid = topology.resolve_switch_id(switch_id)
        eng = topology.engines[sid]
        adapter = topology.adapters[sid]
        return {**eng.snapshot(),
                "switch_id": sid,
                "revision": topology.revision,
                "configuration_revision": topology.configuration_revision,
                "snmp_status": adapter.status(),
                "topology_summary": {"switch_count": len(topology.switch_order), "link_count": len(topology.links)},
                # Container-side listener ports fixed by the image (null natively).
                "fixed_ports": {"snmp": fixed_port("snmp"), "coa": fixed_port("coa")},
                "warning": ("Storage is faulted (" + eng.storage_fault + "). Showing the last confirmed snapshot; "
                            "writes and trap sends require a successful restart from the saved database."
                            if eng.storage_fault else
                            getattr(app.state, "startup_warning", None) or topology.startup_warning or app.state.background_error)}

    route_permissions.add("GET", "/api/v1/state", "state:read")
    @app.get("/api/v1/state")
    async def state(switch_id: str | None = None):
        return _switch_state_response(switch_id)

    route_permissions.add("GET", "/api/v1/snmp/status", "state:read")
    @app.get("/api/v1/snmp/status")
    async def snmp_status(switch_id: str | None = None):
        return app.state.topology.get_adapter(switch_id).status()

    route_permissions.add("GET", "/api/v1/scenarios/export", "scenario:export")
    @app.get("/api/v1/scenarios/export")
    async def export():
        return app.state.topology.export_scenario()

    route_permissions.add("GET", "/api/v1/topology", "state:read")
    @app.get("/api/v1/topology", tags=["topology"])
    async def topology_state():
        return app.state.topology.topology_snapshot(background_error=app.state.background_error)

    route_permissions.add("GET", "/api/v1/topology/export", "scenario:export")
    @app.get("/api/v1/topology/export", tags=["topology"])
    async def topology_export():
        return app.state.topology.export_scenario()

    route_permissions.add("GET", "/api/v1/switches", "state:read")
    @app.get("/api/v1/switches", tags=["switches"])
    async def list_switches():
        snap = app.state.topology.topology_snapshot(background_error=app.state.background_error)
        return {"switches": snap["switches"]}

    route_permissions.add("POST", "/api/v1/switches", "configuration:write")
    @app.post("/api/v1/switches", tags=["switches"])
    async def create_switch(request: Request, body: SwitchCreate):
        data = body.model_dump(exclude_unset=True)
        expected = data.pop("expected_revision", None)
        expected_config = data.pop("expected_configuration_revision", None)
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            if data.get("copy_snmp_access_from") is not None or data.get("copy_radius_settings_from") is not None:
                enforce(request, "security:write")
            topology.check_lab_revision(expected, expected_config)
            result = await topology.create_switch(data)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("GET", "/api/v1/switches/{id}", "state:read")
    @app.get("/api/v1/switches/{id}", tags=["switches"])
    async def get_switch(id: str):
        return _switch_state_response(id)

    route_permissions.add("DELETE", "/api/v1/switches/{id}", "configuration:write")
    @app.delete("/api/v1/switches/{id}", tags=["switches"])
    async def delete_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            result = await topology.delete_switch(id)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/reboot", "configuration:write")
    @app.post("/api/v1/switches/{id}/reboot", tags=["switches"])
    async def reboot_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.reboot_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/shutdown", "configuration:write")
    @app.post("/api/v1/switches/{id}/shutdown", tags=["switches"])
    async def shutdown_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.shutdown_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/power-on", "configuration:write")
    @app.post("/api/v1/switches/{id}/power-on", tags=["switches"])
    async def power_on_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.power_on_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/save", "configuration:write")
    @app.post("/api/v1/switches/{id}/save", tags=["switches"])
    async def save_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            eng = topology.get_engine(id)
            adapter = topology.get_adapter(id)
            result = await topology.execute_mutation(
                id, "save-startup", {}, body.expected_revision,
                request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
            await adapter._reconcile()
            await eng.dynamic.reconcile()
            topology._sync_revisions_from(eng)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/copy-settings", ACTION_PERMISSIONS["switch-copy-settings"])
    @app.post("/api/v1/switches/{id}/copy-settings", tags=["switches"])
    async def copy_switch_settings(id: str, request: Request, body: SwitchCopySettings):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["switch-copy-settings"])
            result = await topology.copy_switch_settings(
                id,
                body.source_switch_id,
                snmp=body.snmp,
                radius=body.radius,
                vlans=body.vlans,
                expected=body.expected_revision,
                key=request.headers.get("idempotency-key"),
                expected_config=body.expected_configuration_revision,
            )
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("GET", "/api/v1/switches/{id}/snmp/status", "state:read")
    @app.get("/api/v1/switches/{id}/snmp/status", tags=["switches"])
    async def switch_snmp_status(id: str):
        return app.state.topology.get_adapter(id).status()

    route_permissions.add("GET", "/api/v1/switches/{id}/lldp", "state:read")
    @app.get("/api/v1/switches/{id}/lldp", tags=["switches"])
    async def switch_lldp(id: str):
        eng = app.state.topology.get_engine(id)
        s = eng.state
        cfg = s.cfg
        local_ports = []
        for p in sorted(cfg.ports.values(), key=lambda item: item.bridge_port):
            subtype_code, port_id_bytes, port_id_display = resolve_lldp_port_id(cfg, p)
            local_ports.append({
                "port_id": p.id,
                "bridge_port": p.bridge_port,
                "name": p.name,
                "lldp_mode": p.lldp_mode,
                "notification_enable": p.lldp_notification_enable,
                "port_id_subtype": p.lldp_port_id_subtype,
                "port_id_subtype_code": subtype_code,
                "advertised_port_id": port_id_display,
                "advertised_port_id_hex": port_id_bytes.hex(),
                "advertised_port_desc": resolve_lldp_port_desc(p),
                "tx_tlvs": p.lldp_tx_tlvs.model_dump(mode="json"),
            })
        return {
            "switch_id": id,
            "lldp_enabled": cfg.switch.lldp_enabled,
            "local": {
                "chassis_mac": cfg.switch.base_mac,
                "sys_name": cfg.switch.name,
                "sys_descr": cfg.switch.identity.sys_descr,
                "management_ip": effective_management_ip(cfg),
                "ports": local_ports,
            },
            "stats": s.lldp_stats.copy(),
            "neighbors": eng.lldp_snapshot(),
            "revision": app.state.topology.revision,
        }

    route_permissions.add("GET", "/api/v1/switches/{id}/events", "state:read")
    @app.get("/api/v1/switches/{id}/events", tags=["switches"])
    async def switch_events(id: str, after: int = 0, limit: int = 200):
        s = app.state.topology.get_engine(id).state
        sliced = _events_after(s.events, after)
        return {"events": sliced[:max(1, min(limit, 2000))], "latest": s.event_id,
                "oldest": s.events[0]["id"] if s.events else 0}

    route_permissions.add("GET", "/api/v1/links", "state:read")
    @app.get("/api/v1/links", tags=["links"])
    async def list_links():
        return {"links": app.state.topology.topology_snapshot(background_error=app.state.background_error)["links"]}

    route_permissions.add("POST", "/api/v1/links", "configuration:write")
    @app.post("/api/v1/links", tags=["links"])
    async def create_link(request: Request, body: LinkCreate):
        data = body.model_dump(exclude_unset=True)
        expected = data.pop("expected_revision", None)
        expected_config = data.pop("expected_configuration_revision", None)
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            topology.check_lab_revision(expected, expected_config)
            result = await topology.create_link(data)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("PATCH", "/api/v1/links/{id}", "configuration:write")
    @app.patch("/api/v1/links/{id}", tags=["links"])
    async def edit_link(id: str, request: Request, body: LinkPatch):
        data = body.model_dump(exclude_unset=True)
        expected = data.pop("expected_revision", None)
        expected_config = data.pop("expected_configuration_revision", None)
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            topology.check_lab_revision(expected, expected_config)
            result = await topology.edit_link(id, data)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("DELETE", "/api/v1/links/{id}", "configuration:write")
    @app.delete("/api/v1/links/{id}", tags=["links"])
    async def delete_link(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            topology.check_lab_revision(body.expected_revision, body.expected_configuration_revision)
            result = await topology.delete_link(id)
        return {**result, "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    def _events_after(event_list, after):
        if not event_list or after >= event_list[-1]["id"]:
            return []
        if after <= 0 or after < event_list[0]["id"]:
            return event_list
        idx = bisect_right(event_list, after, key=lambda e: e["id"])
        return event_list[idx:]

    route_permissions.add("GET", "/api/v1/events", "state:read")
    @app.get("/api/v1/events")
    async def events(after: int = 0, limit: int = 200, switch_id: str | None = None):
        s = app.state.topology.get_engine(switch_id).state
        sliced = _events_after(s.events, after)
        return {"events": sliced[:max(1, min(limit, 2000))], "latest": s.event_id,
                "oldest": s.events[0]["id"] if s.events else 0}

    route_permissions.add("GET", "/api/v1/events/stream", "state:read")
    @app.get("/api/v1/events/stream")
    async def stream(request: Request, after: int = 0, switch_id: str | None = None):
        eng = app.state.topology.get_engine(switch_id)
        async def generate():
            cursor = after
            while not await request.is_disconnected():
                session = app.state.management.current(request.cookies.get("switchlab_session"))
                if not app.state.management.permits(session, "state:read"):
                    break
                batch = _events_after(eng.state.events, cursor)
                for event in batch:
                    if not app.state.management.permits(app.state.management.current(request.cookies.get("switchlab_session")), "state:read"):
                        return
                    yield f"id: {event['id']}\ndata: {json.dumps(event)}\n\n"
                    cursor = event["id"]
                if not batch:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1)
        return StreamingResponse(generate(), media_type="text/event-stream")

    route_permissions.add("GET", "/api/v1/vlans/{vid}/deletion-preview", "state:read")
    @app.get("/api/v1/vlans/{vid}/deletion-preview")
    async def preview(vid: int, switch_id: str | None = None):
        topology = app.state.topology
        s = topology.get_engine(switch_id).state
        if vid not in s.cfg.vlans:
            raise HTTPException(404, "VLAN not found")
        return {"vid": vid, "fallback_ports": [p.name for p in s.cfg.ports.values() if p.pvid == vid],
                "membership_ports": [p.name for p in s.cfg.ports.values() if vid in p.admitted],
                "revision": topology.revision, "configuration_revision": topology.configuration_revision}

    route_permissions.add("GET", "/api/v1/endpoints", "state:read")
    @app.get("/api/v1/endpoints", tags=["endpoints"])
    async def read_endpoints():
        return app.state.topology.endpoints_snapshot()

    route_permissions.add("GET", "/api/v1/endpoints/{id}", "state:read")
    @app.get("/api/v1/endpoints/{id}", tags=["endpoints"])
    async def read_one_endpoint(id: str):
        result = app.state.topology.endpoints_snapshot(id)
        if result is None:
            raise HTTPException(404, "Resource not found")
        return result

    route_permissions.add("GET", "/api/v1/radius/materials", "state:read")
    @app.get("/api/v1/radius/materials", tags=["radius"])
    async def read_radius_materials():
        return app.state.topology.materials_snapshot()

    route_permissions.add("GET", "/api/v1/radius/templates", "state:read")
    @app.get("/api/v1/radius/templates", tags=["radius"])
    async def read_radius_templates():
        return app.state.topology.templates_snapshot()

    route_permissions.add("GET", "/api/v1/radius/cas", "state:read")
    @app.get("/api/v1/radius/cas", tags=["radius"])
    async def read_radius_cas():
        return app.state.topology.certificate_authorities_snapshot()

    for family, key in (("switch","switch"), ("ports","ports"), ("vlans","vlans"), ("fdb","fdb"), ("arp","arp"),
                        ("snmp/settings","snmp"), ("snmp/credentials","credentials"), ("snmp/groups","groups"), ("snmp/views","views"), ("notifications/targets","targets")):
        def register_read(family, key):
            route_permissions.add("GET", "/api/v1/"+family, "state:read")
            async def collection(switch_id: str | None = None):
                result = app.state.topology.get_engine(switch_id).resource_snapshot(key)
                return {**result, "revision": app.state.topology.revision}
            app.add_api_route("/api/v1/"+family, collection, methods=["GET"], name="read_"+key)
            if key in ("ports", "vlans"):
                route_permissions.add("GET", "/api/v1/"+family+"/{id}", "state:read")
                async def item(id: str, switch_id: str | None = None):
                    result = app.state.topology.get_engine(switch_id).resource_snapshot(key, id)
                    if result is None:
                        raise HTTPException(404, "Resource not found")
                    return {**result, "revision": app.state.topology.revision}
                app.add_api_route("/api/v1/"+family+"/{id}", item, methods=["GET"], name="read_one_"+key)
        register_read(family,key)

    static = Path(__file__).parent/"static"
    if static.is_dir():
        app.mount("/assets", StaticFiles(directory=static/"assets"), name="assets")
        @app.get("/", include_in_schema=False)
        async def index():
            return FileResponse(static/"index.html")
    return app


app = create_app()
