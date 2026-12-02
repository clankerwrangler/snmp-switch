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
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette._utils import get_route_path
from cryptography.fernet import Fernet
from pydantic import Field, ValidationError, create_model, model_validator

from .engine import CommandError, Engine
from .csr import generate_csr, validate_csr_parameters
from .models import Configuration, Credential, CredentialAuth, AccessGroup, PollingAccess, WritingAccess, Endpoint, Identity, Link, Record, SnmpSettings, Source, StaticArpEntry, Switch, Target, View, RadiusSettings, RadiusServer, RadiusMaterial, SupplicantProfile, SupplicantTemplate, AccountingSettings, DynamicSettings, DynamicSender, effective_management_ip, initial_configuration, random_switch_base_mac
from .common import fixed_port, require
from .snmp import SnmpAdapter
from .storage import Store, StorageFault, RollbackFailed, CommitUncertain
from .management import Management, RoutePermissions, ROLE_PERMISSIONS, ACTION_PERMISSIONS, PUBLIC_ROUTES, ViewerConflict, SessionCapacity
from .topology import Topology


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


from .models import Port

PortCreate = patch_model("PortCreate", Port, ["name", "speed", "mtu"])
PortPatch = patch_model("PortPatch", Port, [k for k in Port.model_fields if k not in ("id", "bridge_port", "if_index")])
_BULK_PORT_FIELDS = [k for k in Port.model_fields if k not in ("id", "name", "alias", "bridge_port", "if_index")]
PortBulkPatch = create_model(
    "PortBulkPatch",
    __base__=Revision,
    port_ids=(list[str], Field(min_length=1, max_length=512)),
    **{k: (Port.model_fields[k].annotation | None, None) for k in _BULK_PORT_FIELDS},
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


RadiusSettingsWrite = patch_model("RadiusSettingsWrite", RadiusSettings, [name for name in RadiusSettings.model_fields if name not in ("servers", "materials", "templates", "accounting", "dynamic_authorization")])
RadiusServerWrite = create_model("RadiusServerWrite", __base__=patch_model("RadiusServerFields", RadiusServer, list(RadiusServer.model_fields)),
    position=(int | None, Field(default=None, ge=0, le=15)))
AccountingSettingsWrite = patch_model("AccountingSettingsWrite", AccountingSettings, [name for name in AccountingSettings.model_fields if name != "targets"])
DynamicSettingsWrite = patch_model("DynamicSettingsWrite", DynamicSettings, [name for name in DynamicSettings.model_fields if name != "senders"])
DynamicSenderWrite = patch_model("DynamicSenderWrite", DynamicSender, list(DynamicSender.model_fields))
RadiusMaterialWrite = patch_model("RadiusMaterialWrite", RadiusMaterial, list(RadiusMaterial.model_fields))


class RadiusMaterialCsrCreate(Revision):
    label: str = Field(min_length=1, max_length=80)
    common_name: str = Field(min_length=1, max_length=64)
    key_type: Literal["rsa2048", "rsa3072", "ec256"] = "rsa2048"
    dns_names: list[str] | str | None = None
    upn: str | None = Field(default=None, max_length=256)
    email: str | None = Field(default=None, max_length=254)
    organization: str | None = Field(default=None, max_length=64)
    organizational_unit: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=2)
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
            upn=self.upn,
            email=self.email,
            organization=self.organization,
            organizational_unit=self.organizational_unit,
            country=self.country,
        )
        self.common_name = params.common_name
        self.dns_names = list(params.dns_names)
        self.upn = params.upn
        self.email = params.email
        self.organization = params.organization
        self.organizational_unit = params.organizational_unit
        self.country = params.country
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
            raise ValueError("Supply either a PEM certificate or an uploaded DER/PEM certificate file")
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
        task = adapter = None
        try:
            app.state.management = Management(store)
            saved = store.load()
            cfg = saved or configuration or initial_configuration(int(os.environ.get("SWITCHLAB_PORT_COUNT", "24")))
            if saved is None and configuration is None:
                cfg.switch.base_mac = random_switch_base_mac()
                cfg.snmp = SnmpSettings(host=os.environ.get("SWITCHLAB_SNMP_DEFAULT_HOST") or cfg.snmp.host)
                # In a container a loopback listener cannot receive from a published port.
                if coa_host := os.environ.get("SWITCHLAB_COA_DEFAULT_HOST"):
                    dynamic = cfg.radius.dynamic_authorization
                    cfg.radius.dynamic_authorization = type(dynamic).model_validate({**dynamic.model_dump(), "host": coa_host})
            if getattr(store, "startup_warning", None):
                app.state.startup_warning = store.startup_warning
            # An explicit overlay applies only to a fresh database, never to upgrades.
            overlay = os.environ.get("SWITCHLAB_CONFIG")
            if overlay and saved is None:
                raw = json.loads(Path(overlay).read_text())
                merged = cfg.model_dump(mode="json")
                if "identity" in raw:
                    merged["switch"]["identity"].update(raw["identity"])
                if "snmp" in raw:
                    merged["snmp"].update(raw["snmp"])
                try:
                    cfg = Configuration.model_validate(merged)
                except ValidationError:
                    # Repairable identity/setup failure must not make the UI unavailable.
                    app.state.startup_warning = "Invalid startup configuration; SNMP remains disabled. Repair settings."
            app.state.engine = Engine(cfg, store)
            adapter = app.state.adapter = SnmpAdapter(app.state.engine, store)
            app.state.topology = Topology(app.state.engine, adapter, store)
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
                await app.state.topology.close_secondary(step)
            if hasattr(app.state, "engine"):
                await step(app.state.engine.dynamic.close)
                await step(app.state.engine.close_radius)
            if adapter is not None:
                await step(adapter.close)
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
                             "storage_status": app.state.engine.storage_status()}, status_code=503)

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
            if not hasattr(app.state, "engine"):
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
        return {"ready": hasattr(app.state, "engine")}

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
        async with app.state.adapter.io_lock:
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

    def mutation(method, path, model, action, transform=None):
        permission = ACTION_PERMISSIONS[action]
        route_permissions.add(method, "/api/v1"+path, permission)
        async def handler(request: Request, body):
            data = body.model_dump(exclude_unset=True)
            expected = data.pop("expected_revision", None)
            expected_config = data.pop("expected_configuration_revision", None)
            payload = transform(data, request.path_params) if transform else data
            topology = app.state.topology
            switch_id = request.query_params.get("switch_id") or Topology.PRIMARY
            # The gate, reconfiguration and all send paths share this boundary.
            async with topology.io_lock:
                enforce(request, permission)
                eng = topology.get_engine(switch_id)
                adapter = topology.get_adapter(switch_id)
                idem_key = request.headers.get("idempotency-key")
                if action == "reboot":
                    result = await topology.reboot_switch(switch_id, expected, idem_key, expected_config)
                elif action == "shutdown":
                    result = await topology.shutdown_switch(switch_id, expected, idem_key, expected_config)
                elif action == "power-on":
                    result = await topology.power_on_switch(switch_id, expected, idem_key, expected_config)
                elif action in ("pause", "resume", "advance"):
                    result = await topology.execute_clock(switch_id, action, payload, expected, idem_key, expected_config)
                    await adapter._reconcile()
                    await eng.dynamic.reconcile()
                elif action == "import":
                    result = await topology.import_scenario(payload, switch_id=switch_id, expected=expected, key=idem_key, expected_config=expected_config)
                    await topology.reconcile_all_adapters()
                else:
                    result = await topology.execute_mutation(switch_id, action, payload, expected, idem_key, expected_config)
                    if action in _TOPOLOGY_AFFECTING_ACTIONS:
                        await topology.reconcile_topology()
                    await adapter._reconcile()
                    await eng.dynamic.reconcile()
            # Reconciliation may commit coldStart; return the current write revision.
            response = {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}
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

    route_permissions.add("POST", "/api/v1/radius/materials/csr", ACTION_PERMISSIONS["radius-material-csr"])
    @app.post("/api/v1/radius/materials/csr", tags=["radius"])
    async def create_radius_material_csr(request: Request, body: RadiusMaterialCsrCreate):
        topology = app.state.topology
        switch_id = request.query_params.get("switch_id") or Topology.PRIMARY
        topology.get_engine(switch_id)
        params = validate_csr_parameters(
            common_name=body.common_name,
            key_type=body.key_type,
            dns_names=body.dns_names,
            upn=body.upn,
            email=body.email,
            organization=body.organization,
            organizational_unit=body.organizational_unit,
            country=body.country,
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
            eng = topology.get_engine(switch_id)
            adapter = topology.get_adapter(switch_id)
            result = await topology.execute_mutation(
                switch_id,
                "radius-material-csr",
                payload,
                body.expected_revision,
                request.headers.get("idempotency-key"),
                body.expected_configuration_revision,
            )
            await adapter._reconcile()
            await eng.dynamic.reconcile()
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}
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
        sid = switch_id or Topology.PRIMARY
        eng = topology.get_engine(sid)
        adapter = topology.get_adapter(sid)
        return {**eng.snapshot(),
                "switch_id": sid,
                "snmp_status": adapter.status(),
                "topology_summary": {"switch_count": len(topology.switch_order), "link_count": len(topology.links)},
                # Container-side listener ports fixed by the image (null natively).
                "fixed_ports": {"snmp": fixed_port("snmp"), "coa": fixed_port("coa")},
                "warning": ("Storage is faulted (" + eng.storage_fault + "). Showing the last confirmed snapshot; "
                            "writes and trap sends require a successful restart from the saved database."
                            if eng.storage_fault else
                            getattr(app.state, "startup_warning", None) or app.state.background_error)}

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
        return app.state.topology.topology_snapshot()

    route_permissions.add("GET", "/api/v1/topology/export", "scenario:export")
    @app.get("/api/v1/topology/export", tags=["topology"])
    async def topology_export():
        return app.state.topology.export_scenario(force_v2=True)

    route_permissions.add("GET", "/api/v1/switches", "state:read")
    @app.get("/api/v1/switches", tags=["switches"])
    async def list_switches():
        snap = app.state.topology.topology_snapshot()
        return {"switches": snap["switches"]}

    def _check_primary_revision(expected, expected_config):
        primary = app.state.engine.state
        require(expected is None or expected == primary.revision, "Stale state revision; reload and retry")
        require(expected_config is None or expected_config == primary.configuration_revision,
                "Configuration changed while editing; reload and retry")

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
            _check_primary_revision(expected, expected_config)
            result = await topology.create_switch(data)
        primary = app.state.engine.state
        return {**result, "revision": primary.revision, "configuration_revision": primary.configuration_revision}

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
            _check_primary_revision(body.expected_revision, body.expected_configuration_revision)
            result = await topology.delete_switch(id)
        primary = app.state.engine.state
        return {**result, "revision": primary.revision, "configuration_revision": primary.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/reboot", "configuration:write")
    @app.post("/api/v1/switches/{id}/reboot", tags=["switches"])
    async def reboot_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.reboot_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
            eng = topology.get_engine(id)
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/shutdown", "configuration:write")
    @app.post("/api/v1/switches/{id}/shutdown", tags=["switches"])
    async def shutdown_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.shutdown_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
            eng = topology.get_engine(id)
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/power-on", "configuration:write")
    @app.post("/api/v1/switches/{id}/power-on", tags=["switches"])
    async def power_on_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            result = await topology.power_on_switch(
                id, body.expected_revision, request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
            eng = topology.get_engine(id)
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/save", "configuration:write")
    @app.post("/api/v1/switches/{id}/save", tags=["switches"])
    async def save_switch(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            eng = topology.get_engine(id)
            adapter = topology.get_adapter(id)
            result = await eng.execute(
                "save-startup", {}, body.expected_revision,
                request.headers.get("idempotency-key"), body.expected_configuration_revision
            )
            await adapter._reconcile()
            await eng.dynamic.reconcile()
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}

    route_permissions.add("POST", "/api/v1/switches/{id}/copy-settings", ACTION_PERMISSIONS["switch-copy-settings"])
    @app.post("/api/v1/switches/{id}/copy-settings", tags=["switches"])
    async def copy_switch_settings(id: str, request: Request, body: SwitchCopySettings):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, ACTION_PERMISSIONS["switch-copy-settings"])
            eng = topology.get_engine(id)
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
        return {**result, "revision": eng.state.revision, "configuration_revision": eng.state.configuration_revision}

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
        return {
            "switch_id": id,
            "lldp_enabled": cfg.switch.lldp_enabled,
            "local": {
                "chassis_mac": cfg.switch.base_mac,
                "sys_name": cfg.switch.name,
                "sys_descr": cfg.switch.identity.sys_descr,
                "management_ip": effective_management_ip(cfg),
            },
            "stats": s.lldp_stats.copy(),
            "neighbors": eng.lldp_snapshot(),
            "revision": s.revision,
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
        return {"links": app.state.topology.topology_snapshot()["links"]}

    route_permissions.add("POST", "/api/v1/links", "configuration:write")
    @app.post("/api/v1/links", tags=["links"])
    async def create_link(request: Request, body: LinkCreate):
        data = body.model_dump(exclude_unset=True)
        expected = data.pop("expected_revision", None)
        expected_config = data.pop("expected_configuration_revision", None)
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            _check_primary_revision(expected, expected_config)
            result = await topology.create_link(data)
        primary = app.state.engine.state
        return {**result, "revision": primary.revision, "configuration_revision": primary.configuration_revision}

    route_permissions.add("PATCH", "/api/v1/links/{id}", "configuration:write")
    @app.patch("/api/v1/links/{id}", tags=["links"])
    async def edit_link(id: str, request: Request, body: LinkPatch):
        data = body.model_dump(exclude_unset=True)
        expected = data.pop("expected_revision", None)
        expected_config = data.pop("expected_configuration_revision", None)
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            _check_primary_revision(expected, expected_config)
            result = await topology.edit_link(id, data)
        primary = app.state.engine.state
        return {**result, "revision": primary.revision, "configuration_revision": primary.configuration_revision}

    route_permissions.add("DELETE", "/api/v1/links/{id}", "configuration:write")
    @app.delete("/api/v1/links/{id}", tags=["links"])
    async def delete_link(id: str, request: Request, body: Revision):
        topology = app.state.topology
        async with topology.io_lock:
            enforce(request, "configuration:write")
            _check_primary_revision(body.expected_revision, body.expected_configuration_revision)
            result = await topology.delete_link(id)
        primary = app.state.engine.state
        return {**result, "revision": primary.revision, "configuration_revision": primary.configuration_revision}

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
        s = app.state.topology.get_engine(switch_id).state
        if vid not in s.cfg.vlans:
            raise HTTPException(404, "VLAN not found")
        return {"vid": vid, "fallback_ports": [p.name for p in s.cfg.ports.values() if p.pvid == vid],
                "membership_ports": [p.name for p in s.cfg.ports.values() if vid in p.admitted], "revision": s.revision, "configuration_revision": s.configuration_revision}

    for family, key in (("switch","switch"), ("ports","ports"), ("endpoints","endpoints"), ("vlans","vlans"), ("fdb","fdb"), ("arp","arp"),
                        ("snmp/settings","snmp"), ("snmp/credentials","credentials"), ("snmp/groups","groups"), ("snmp/views","views"), ("notifications/targets","targets")):
        def register_read(family, key):
            route_permissions.add("GET", "/api/v1/"+family, "state:read")
            async def collection(switch_id: str | None = None):
                return app.state.topology.get_engine(switch_id).resource_snapshot(key)
            app.add_api_route("/api/v1/"+family, collection, methods=["GET"], name="read_"+key)
            if key in ("ports", "endpoints", "vlans"):
                route_permissions.add("GET", "/api/v1/"+family+"/{id}", "state:read")
                async def item(id: str, switch_id: str | None = None):
                    result = app.state.topology.get_engine(switch_id).resource_snapshot(key, id)
                    if result is None:
                        raise HTTPException(404, "Resource not found")
                    return result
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
