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
from .models import Configuration, Credential, CredentialAuth, AccessGroup, PollingAccess, WritingAccess, Endpoint, Identity, Record, SnmpSettings, Source, Switch, Target, View, RadiusSettings, RadiusServer, RadiusMaterial, SupplicantProfile, SupplicantTemplate, AccountingSettings, DynamicSettings, DynamicSender, initial_configuration
from .common import fixed_port
from .snmp import SnmpAdapter
from .storage import Store, StorageFault, RollbackFailed, CommitUncertain
from .management import Management, RoutePermissions, ROLE_PERMISSIONS, ACTION_PERMISSIONS, PUBLIC_ROUTES, ViewerConflict, SessionCapacity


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


class VlanEdit(Revision):
    name: str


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
EndpointPatch = patch_model("EndpointPatch", Endpoint, ["name", "metadata", "active", "sources"])
SwitchPatch = patch_model("SwitchPatch", Switch, [k for k in Switch.model_fields if k not in ("id", "port_count", "next_bridge_port", "next_if_index")])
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
            await app.state.adapter.reconcile()
            await app.state.engine.dynamic.reconcile()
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
                        await app.state.engine.dynamic.reconcile()
                        await app.state.engine.dynamic.prune()
                        await app.state.engine.authentication.service()
                        await app.state.engine.accounting.service()
                        if app.state.engine.storage_fault:
                            continue
                        if (app.state.adapter.error == "listener_bind_failed" and
                                app.state.engine.state.gate() and now - last_bind_retry >= 1.0):
                            last_bind_retry = now
                            await app.state.adapter.reconcile()
                        await app.state.engine.continue_advance()
                        if not app.state.engine.state.cfg.paused:
                            await app.state.engine.execute("advance", {"duration_ms": max(1, min(elapsed, 60000)), "automatic": True})
                        await app.state.adapter.drain_one()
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
            if len(bucket) >= (20 if group == "auth" and request.method == "POST" else 1200):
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

    def mutation(method, path, model, action, transform=None):
        permission = ACTION_PERMISSIONS[action]
        route_permissions.add(method, "/api/v1"+path, permission)
        async def handler(request: Request, body):
            data = body.model_dump(exclude_unset=True)
            expected = data.pop("expected_revision", None)
            expected_config = data.pop("expected_configuration_revision", None)
            payload = transform(data, request.path_params) if transform else data
            adapter = app.state.adapter
            # The gate, reconfiguration and all send paths share this boundary.
            async with adapter.io_lock:
                enforce(request, permission)
                previous = app.state.engine.state
                result = await app.state.engine.execute(action, payload, expected, request.headers.get("idempotency-key"), expected_config)
                if action == "reboot" and app.state.engine.state is not previous:
                    await adapter._close_async()
                    adapter.configured = {}
                    adapter.cold_sent = False
                await adapter._reconcile()
                await app.state.engine.dynamic.reconcile()
            # Reconciliation may commit coldStart; return the current write revision.
            response = {**result, "revision": app.state.engine.state.revision, "configuration_revision": app.state.engine.state.configuration_revision}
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
    mutation("DELETE", "/radius/materials/{id}", Revision, "radius-material-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/radius/templates", RadiusTemplateWrite, "radius-template-save")
    mutation("DELETE", "/radius/templates/{id}", Revision, "radius-template-delete", lambda d,p: {"id":p["id"]})
    mutation("POST", "/endpoints/{id}/supplicant", SourceSupplicantWrite, "source-supplicant-save", lambda d,p: {"id":p["id"], **d})
    mutation("POST", "/endpoints/{id}/authentication", SourceAuthentication, "source-authentication", lambda d,p: {"id":p["id"], **d})
    mutation("PATCH", "/switch", SwitchPatch, "switch-edit")
    mutation("POST", "/ports", PortCreate, "port-create")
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
    for action in ("pause", "resume"):
        mutation("POST", "/clock/"+action, Revision, action)
    mutation("POST", "/clock/advance", Advance, "advance")
    mutation("POST", "/clock/advance/{id}/cancel", Revision, "advance-cancel", lambda d,p: {"id":p["id"]})
    mutation("POST", "/switch/save", Revision, "save-startup")
    mutation("POST", "/switch/reboot", Revision, "reboot")
    mutation("PATCH", "/snmp/settings", SnmpPatch, "snmp-settings")
    for route, model, prefix in (("snmp/credentials", CredentialWrite, "credential"), ("snmp/groups", GroupWrite, "group"), ("snmp/views", ViewWrite, "view"), ("notifications/targets", TargetWrite, "target")):
        mutation("POST", "/"+route, model, prefix+"-save")
        mutation("PUT", "/"+route+"/{id}", model, prefix+"-save", lambda d,p: {**d, **p})
        mutation("DELETE", "/"+route+"/{id}", Revision, prefix+"-delete", lambda d,p: p)
    mutation("POST", "/notifications/targets/{id}/test", Revision, "test-notification", lambda d,p: {"target_id":p["id"]})
    mutation("POST", "/scenarios/import", Import, "import", lambda d,p: d["scenario"])

    route_permissions.add("GET", "/api/v1/state", "state:read")
    @app.get("/api/v1/state")
    async def state():
        return {**app.state.engine.snapshot(), "snmp_status": app.state.adapter.status(),
                # Container-side listener ports fixed by the image (null natively).
                "fixed_ports": {"snmp": fixed_port("snmp"), "coa": fixed_port("coa")},
                "warning": ("Storage is faulted (" + app.state.engine.storage_fault + "). Showing the last confirmed snapshot; "
                            "writes and trap sends require a successful restart from the saved database."
                            if app.state.engine.storage_fault else
                            getattr(app.state, "startup_warning", None) or app.state.background_error)}

    route_permissions.add("GET", "/api/v1/snmp/status", "state:read")
    @app.get("/api/v1/snmp/status")
    async def snmp_status():
        return app.state.adapter.status()

    route_permissions.add("GET", "/api/v1/scenarios/export", "scenario:export")
    @app.get("/api/v1/scenarios/export")
    async def export():
        return app.state.engine.export()

    def _events_after(event_list, after):
        if not event_list or after >= event_list[-1]["id"]:
            return []
        if after <= 0 or after < event_list[0]["id"]:
            return event_list
        idx = bisect_right(event_list, after, key=lambda e: e["id"])
        return event_list[idx:]

    route_permissions.add("GET", "/api/v1/events", "state:read")
    @app.get("/api/v1/events")
    async def events(after: int = 0, limit: int = 200):
        s = app.state.engine.state
        sliced = _events_after(s.events, after)
        return {"events": sliced[:max(1, min(limit, 2000))], "latest": s.event_id,
                "oldest": s.events[0]["id"] if s.events else 0}

    route_permissions.add("GET", "/api/v1/events/stream", "state:read")
    @app.get("/api/v1/events/stream")
    async def stream(request: Request, after: int = 0):
        async def generate():
            cursor = after
            while not await request.is_disconnected():
                session = app.state.management.current(request.cookies.get("switchlab_session"))
                if not app.state.management.permits(session, "state:read"):
                    break
                batch = _events_after(app.state.engine.state.events, cursor)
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
    async def preview(vid: int):
        s = app.state.engine.state
        if vid not in s.cfg.vlans:
            raise HTTPException(404, "VLAN not found")
        return {"vid": vid, "fallback_ports": [p.name for p in s.cfg.ports.values() if p.pvid == vid],
                "membership_ports": [p.name for p in s.cfg.ports.values() if vid in p.admitted], "revision": s.revision, "configuration_revision": s.configuration_revision}

    for family, key in (("switch","switch"), ("ports","ports"), ("endpoints","endpoints"), ("vlans","vlans"), ("fdb","fdb"),
                        ("snmp/settings","snmp"), ("snmp/credentials","credentials"), ("snmp/groups","groups"), ("snmp/views","views"), ("notifications/targets","targets")):
        def register_read(family, key):
            route_permissions.add("GET", "/api/v1/"+family, "state:read")
            async def collection():
                return app.state.engine.resource_snapshot(key)
            app.add_api_route("/api/v1/"+family, collection, methods=["GET"], name="read_"+key)
            if key in ("ports", "endpoints", "vlans"):
                route_permissions.add("GET", "/api/v1/"+family+"/{id}", "state:read")
                async def item(id: str):
                    result = app.state.engine.resource_snapshot(key, id)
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
