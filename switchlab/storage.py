"""SQLite configuration transactions; encryption key lives outside the database."""
import copy
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from cryptography.fernet import Fernet

from .models import Configuration, Identity, Port, Switch, RadiusSettings, default_views
from pydantic import ValidationError
from .management import ViewerPolicy, ViewerConflict


# Physical lab fields remain automatically durable; every other switch/port
# field belongs to the explicitly saved startup policy. These are simulator
# hardware choices, not persistence rules inferred from MIB writability.
LAB_SWITCH_FIELDS = ("id", "port_count", "next_bridge_port", "next_if_index", "base_mac", "description", "fdb_limit", "endpoint_limit", "source_limit", "powered_on")
LAB_PORT_FIELDS = ("id", "if_index", "bridge_port", "name", "mode", "shared_partner", "forced_down", "speed", "mtu")


def split_configuration(cfg):
    startup = cfg.model_dump(mode="json")
    lab = {"switch": {key: startup["switch"].pop(key) for key in LAB_SWITCH_FIELDS},
           "ports": {pid: {key: port.pop(key) for key in LAB_PORT_FIELDS}
                     for pid, port in startup["ports"].items()},
           "radius": {key: startup["radius"].pop(key) for key in ("materials", "templates", "certificate_authorities")}}
    for key in ("endpoints", "attachments", "paused"):
        lab[key] = startup.pop(key)
    return lab, startup


def _shape(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Invalid stored configuration fragment")


def _default_port_policy(hardware):
    return {key: value for key, value in Port.model_validate(hardware).model_dump(mode="json").items()
            if key not in LAB_PORT_FIELDS}


def reconciled_startup(startup, ports):
    # Exact hardware IDs alone select saved policy. A replaced interface does not
    # inherit the removed interface's policy merely by reusing its numeric index.
    return {**startup, "ports": {pid: startup["ports"][pid] if pid in startup["ports"]
                                else _default_port_policy(port)
                                for pid, port in ports.items()}}


def _complete_shape(value, normalized):
    # Stored split records are complete, unlike sparse API requests and legacy
    # whole-configuration inputs. Never let a model default fill a lost nested
    # restriction (for example control=auto or a nonempty source-IP filter).
    if isinstance(normalized, dict):
        _shape(value, normalized)
        for key, child in normalized.items():
            _complete_shape(value[key], child)
    elif isinstance(normalized, list):
        if not isinstance(value, list) or len(value) != len(normalized):
            raise ValueError("Invalid stored configuration collection")
        for child, expected in zip(value, normalized):
            _complete_shape(child, expected)


_ADDITIVE_LAB_SWITCH_FIELDS = {"powered_on": True}
_ADDITIVE_LAB_RADIUS_FIELDS = {"certificate_authorities": {}}
_ADDITIVE_SWITCH_FIELDS = {"management_ip": None, "lldp_enabled": True, "arp_aging_seconds": 300}
_ADDITIVE_PORT_LLDP_TLVS = {
    "port_desc": True,
    "sys_name": True,
    "sys_desc": True,
    "sys_cap": True,
    "mgmt_addr": True,
    "port_vlan": False,
    "vlan_name": False,
    "max_frame_size": False,
}
_ADDITIVE_PORT_FIELDS = {
    "lldp_mode": "txAndRx",
    "lldp_notification_enable": False,
    "lldp_port_id_subtype": "interfaceName",
    "lldp_port_id_override": None,
    "lldp_port_desc_override": None,
    "lldp_tx_tlvs": _ADDITIVE_PORT_LLDP_TLVS,
}
_ADDITIVE_RADIUS_FIELDS = {"accept_non_rfc_attributes": True}
_ADDITIVE_STARTUP_FIELDS = {"static_arp": {}}


def compose_configuration(lab, startup, *, legacy=False):
    _shape(lab, ("switch", "ports", "radius", "endpoints", "attachments", "paused"))
    if not isinstance(startup, dict) or not isinstance(lab["switch"], dict) or not isinstance(lab["radius"], dict):
        raise ValueError("Invalid stored configuration fragment")
    startup_norm = {**_ADDITIVE_STARTUP_FIELDS, **startup}
    _shape(startup_norm, ("schema_version", "switch", "ports", "radius", "vlans", "snmp", "views", "credentials", "groups", "targets", "static_arp"))
    lab_switch = {**_ADDITIVE_LAB_SWITCH_FIELDS, **lab["switch"]}
    _shape(lab_switch, set(LAB_SWITCH_FIELDS) - ({"next_bridge_port", "next_if_index"} if legacy else set()))
    if type(startup_norm["schema_version"]) is not int or startup_norm["schema_version"] != (4 if legacy else 5):
        raise ValueError("Invalid stored configuration schema")
    if not isinstance(startup_norm["switch"], dict) or not isinstance(startup_norm["radius"], dict):
        raise ValueError("Invalid stored configuration fragment")
    startup_switch = {**_ADDITIVE_SWITCH_FIELDS, **startup_norm["switch"]}
    _shape(startup_switch, set(Switch.model_fields) - set(LAB_SWITCH_FIELDS))
    lab_radius = {**_ADDITIVE_LAB_RADIUS_FIELDS, **lab["radius"]}
    _shape(lab_radius, ("materials", "templates", "certificate_authorities"))
    startup_radius = {**_ADDITIVE_RADIUS_FIELDS, **startup_norm["radius"]}
    _shape(startup_radius, set(RadiusSettings.model_fields) - {"materials", "templates", "certificate_authorities"})
    if not isinstance(lab["ports"], dict) or not isinstance(startup_norm["ports"], dict):
        raise ValueError("Invalid stored port configuration")
    for port in lab["ports"].values():
        _shape(port, LAB_PORT_FIELDS)
    startup_ports = {}
    for pid, policy in startup_norm["ports"].items():
        if not isinstance(policy, dict):
            raise ValueError("Invalid stored configuration fragment")
        normalized_policy = {**copy.deepcopy(_ADDITIVE_PORT_FIELDS), **policy}
        _shape(normalized_policy, set(Port.model_fields) - set(LAB_PORT_FIELDS))
        startup_ports[pid] = normalized_policy
    logical = reconciled_startup({**startup_norm, "switch": startup_switch, "radius": startup_radius, "ports": startup_ports}, lab["ports"])
    raw = {**logical, **{key: lab[key] for key in ("endpoints", "attachments", "paused")},
           "switch": {**lab_switch, **logical["switch"]},
           "radius": {**lab_radius, **logical["radius"]},
           "ports": {pid: {**port, **logical["ports"][pid]} for pid, port in lab["ports"].items()}}
    # Validation rejects malformed or missing cross-policy references. No
    # restriction is dropped and no complete saved fragment gets defaulted.
    if legacy:
        raw = Configuration.migrate_port_inventory(raw)
    raw = copy.deepcopy(raw)
    # Pre-selection v5 split records used the fixed SHA-256/AES-128 profile.
    # Fill only these additive fields; all policy/key shape checks stay strict.
    if isinstance(raw.get("credentials"), dict):
        for credential in raw["credentials"].values():
            if isinstance(credential, dict):
                credential.setdefault("auth_protocol", "sha256")
                credential.setdefault("priv_protocol", "aes128")
    if isinstance(raw.get("radius"), dict) and isinstance(raw["radius"].get("materials"), dict):
        for material in raw["radius"]["materials"].values():
            if isinstance(material, dict):
                material.setdefault("csr", None)
                material.setdefault("csr_subject", None)
                material.setdefault("key_type", None)
                material.setdefault("endpoint_id", None)
                material.setdefault("enrollment_ca_id", None)
                material.setdefault("enrollment_request_id", None)
                material.setdefault("enrollment_template", None)
                material.setdefault("enrollment_status", None)
    if isinstance(raw.get("radius"), dict) and isinstance(raw["radius"].get("certificate_authorities"), dict):
        for ca in raw["radius"]["certificate_authorities"].values():
            if isinstance(ca, dict):
                ca.setdefault("ca_name", None)
                ca.setdefault("ldap_host", None)
                ca.setdefault("ldap_port", None)
                ca.setdefault("ldap_transport", None)
    if isinstance(raw.get("radius"), dict) and isinstance(raw["radius"].get("dynamic_authorization"), dict):
        raw["radius"]["dynamic_authorization"].setdefault("require_event_timestamp", False)
        raw["radius"]["dynamic_authorization"].setdefault("require_message_authenticator", False)
    def _default_supplicant(profile):
        if isinstance(profile, dict):
            profile.setdefault("inner_method", None)
            profile.setdefault("machine_method", None)
            profile.setdefault("machine_identity", "")
            profile.setdefault("machine_client_identity_id", None)
            profile.setdefault("machine_password", None)
            profile.setdefault("teap_compat_freeradius", False)
    if isinstance(raw.get("radius"), dict) and isinstance(raw["radius"].get("templates"), dict):
        for tpl in raw["radius"]["templates"].values():
            if isinstance(tpl, dict):
                _default_supplicant(tpl.get("profile"))
    if isinstance(raw.get("vlans"), dict):
        for vlan in raw["vlans"].values():
            if isinstance(vlan, dict):
                vlan.setdefault("svi_ip", None)
    if isinstance(raw.get("endpoints"), dict):
        for ep in raw["endpoints"].values():
            if isinstance(ep, dict) and isinstance(ep.get("sources"), list):
                for src in ep["sources"]:
                    if isinstance(src, dict):
                        src.setdefault("ip_address", None)
                        src.setdefault("target_ip", None)
                        _default_supplicant(src.get("supplicant"))
    cfg = Configuration.model_validate(raw)
    _complete_shape(raw, cfg.model_dump(mode="json"))
    return cfg


class RollbackFailed(RuntimeError):
    pass


class CommitUncertain(RuntimeError):
    pass


class StorageFault(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class Store:
    def __init__(self, path: str, key: bytes):
        self.cipher = Fernet(key)
        self.fault_reason = None
        self.closed = False
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        # Commands remain serialized on the application's event loop. Disabling
        # thread affinity also permits lifespan handoff in ASGI test hosts.
        self.db = sqlite3.connect(path, check_same_thread=False)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS radius_das (fingerprint TEXT PRIMARY KEY, value BLOB NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS switch_events (switch_id TEXT NOT NULL, id INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (switch_id, id))")
            self.db.execute("CREATE TABLE IF NOT EXISTS switch_radius_das (switch_id TEXT NOT NULL, fingerprint TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (switch_id, fingerprint))")
            self.db.execute("DELETE FROM kv WHERE key = ?", ("setup_token",))
            self.db.commit()
            self.last_event = self.db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            self._confirmed_administrator = self.get("admin_hash")
            self._confirmed_viewer = ViewerPolicy.model_validate(self.get("management_viewer", {}))
            self._format_v2 = False
            self._auth_version = self._data_version()
            self._committed_kv = {}
            self._rollback_epoch = 0
        except BaseException:
            self.db.close()
            raise

    def _data_version(self):
        return self.db.execute("PRAGMA data_version").fetchone()[0]

    def _refresh_auth_cache(self):
        version = self._data_version()
        if version != self._auth_version:
            self._confirmed_administrator = self.get("admin_hash")
            self._confirmed_viewer = ViewerPolicy.model_validate(self.get("management_viewer", {}))
            self._format_v2 = False
            self._committed_kv.clear()
            self._auth_version = version

    def require_healthy(self):
        if self.fault_reason or self.closed:
            raise StorageFault(self.fault_reason or "storage_closed")

    def administrator_hash(self):
        # Authentication remains available without exposing an uncommitted setup
        # write. Healthy reads also observe an independently completed setup.
        if not self.fault_reason and not self.closed:
            self._refresh_auth_cache()
        return self._confirmed_administrator

    def _fault(self, reason):
        if self.fault_reason is None:
            self.fault_reason = reason

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(self.cipher.decrypt(row[0])) if row else default

    def put(self, key, value):
        self.require_healthy()
        if key in ("configuration_format", "lab_configuration", "startup_configuration", "startup_revision"):
            self._format_v2 = False
        if key == "admin_hash":
            self._auth_version = -1
        elif key == "management_viewer":
            self._auth_version = -1
        self._committed_kv.pop(key, None)
        self.db.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (key, self.cipher.encrypt(json.dumps(value).encode())))

    def create_administrator(self, password_hash):
        self.require_healthy()
        encrypted = self.cipher.encrypt(json.dumps(password_hash).encode())
        with self.transaction():
            result = self.db.execute("INSERT OR IGNORE INTO kv VALUES (?, ?)", ("admin_hash", encrypted))
        self._confirmed_administrator = self.get("admin_hash")
        self._auth_version = self._data_version()
        return result.rowcount == 1

    def viewer_policy(self):
        if not self.fault_reason and not self.closed:
            self._refresh_auth_cache()
        return self._confirmed_viewer

    def configure_viewer(self, expected_generation, enabled, password_hash=None):
        self.require_healthy()
        with self.transaction():
            # Serialize independent SQLite connections before comparing policy.
            self.db.execute("BEGIN IMMEDIATE")
            current = ViewerPolicy.model_validate(self.get("management_viewer", {}))
            if current.generation != expected_generation:
                raise ViewerConflict("Viewer access changed; reload and retry")
            candidate = ViewerPolicy(enabled=enabled, generation=current.generation + 1,
                                     password_hash=password_hash if password_hash is not None else current.password_hash)
            self.put("management_viewer", candidate.model_dump())
        self._confirmed_viewer = candidate
        self._auth_version = self._data_version()
        return candidate

    def configuration_format(self):
        keys = {row[0] for row in self.db.execute(
            "SELECT key FROM kv WHERE key IN ('configuration_format', 'lab_configuration', 'startup_configuration', 'startup_revision')")}
        if not keys:
            return None
        if keys != {"configuration_format", "lab_configuration", "startup_configuration", "startup_revision"}:
            raise ValueError("Incomplete stored configuration")
        version = self.get("configuration_format")
        if type(version) is not int or version not in (1, 2):
            raise ValueError("Invalid stored configuration format")
        return version

    def load(self):
        self.require_healthy()
        version = self.configuration_format()
        if version is not None:
            revision = self.get("startup_revision")
            if type(revision) is not int or revision < 0:
                raise ValueError("Invalid startup revision")
            return compose_configuration(self.get("lab_configuration"), self.get("startup_configuration"), legacy=version == 1)
        raw = self.get("configuration")
        if raw is not None:
            # Missing saved fields retain their old effective access policy.
            # Fresh defaults must not broaden an existing read or write grant.
            if "views" not in raw:
                raw = {**raw, "views": {key:view.model_dump() for key,view in default_views(legacy=True).items()}}
            try:
                Identity.model_validate(raw["switch"]["identity"])
            except ValidationError:
                self.startup_warning = "Invalid saved identity was disabled. Configure a valid system object ID to enable SNMP."
                raw["switch"]["identity"] = Identity().model_dump()
        return Configuration.model_validate(raw) if raw is not None else None

    def _rollback(self, failure):
        self._format_v2 = False
        self._committed_kv.clear()
        self._rollback_epoch += 1
        try:
            self.db.rollback()
        except Exception as undo:
            self._fault("storage_rollback_failed")
            raise RollbackFailed("Storage rollback failed") from undo
        failure.switchlab_rolled_back = True

    @contextmanager
    def transaction(self):
        self.require_healthy()
        try:
            yield
        except Exception as failure:
            self._rollback(failure)
            raise
        try:
            self.db.commit()
        except Exception as failure:
            self._format_v2 = False
            self._committed_kv.clear()
            self._rollback_epoch += 1
            if not self.db.in_transaction:
                self._fault("storage_commit_unknown")
                raise CommitUncertain("Storage commit outcome is unknown") from failure
            self._rollback(failure)
            raise

    def commit(self, state, idempotency, durable=True, radius_metadata=None, save_startup=False, extra_kv=None):
        encoded_updates = {}
        with self.transaction():
            initial = (not self._format_v2) and (self.configuration_format() != 2)
            if initial or durable:
                lab, logical = split_configuration(state.cfg)
                self.put("lab_configuration", lab)
            if initial or save_startup:
                self.put("startup_configuration", state.startup if state.startup else logical)
                self.put("startup_revision", state.startup_revision)
            if initial:
                self.put("configuration_format", 2)
                self.db.execute("DELETE FROM kv WHERE key = ?", ("configuration",))
            # Revisions and protocol bookkeeping remain durable even when an
            # ordinary logical edit does not save startup configuration.
            # On non-durable runtime commits, skip re-encrypting unchanged KV blobs.
            kv_pairs = (
                ("configuration_revision", state.configuration_revision),
                ("revision", state.revision),
                ("idempotency", idempotency),
                ("outbox", state.outbox),
                ("radius_accounting_outbox", state.accounting_outbox),
                ("radius_accounting_sequence", state.accounting_sequence),
                ("radius_accounting_drops", state.accounting_drops),
            )
            for key, value in kv_pairs:
                encoded = json.dumps(value)
                if initial or durable or self._committed_kv.get(key) != encoded:
                    self.put(key, value)
                    encoded_updates[key] = encoded
            if radius_metadata:
                self._radius_metadata(radius_metadata)
            new_events = [(e["id"], json.dumps(e)) for e in state.events if e["id"] > self.last_event]
            if new_events:
                self.db.executemany("INSERT INTO events VALUES (?, ?)", new_events)
                self.db.execute("DELETE FROM events WHERE id < ?", (max(0, state.event_id - 2000),))
            if extra_kv:
                for key, value in extra_kv.items():
                    self.put(key, value)
        self._format_v2 = True
        self._committed_kv.update(encoded_updates)
        self.last_event = state.event_id

    def radius_decisions(self):
        rows = self.db.execute("SELECT fingerprint, value FROM radius_das LIMIT 4097").fetchall()
        if len(rows) > 4096:
            raise ValueError("Dynamic authorization receipt capacity exceeded")
        return {fingerprint: json.loads(self.cipher.decrypt(value)) for fingerprint,value in rows}

    def _radius_metadata(self, changes):
        # Called only inside the same transaction as the corresponding Runtime.
        for name in ("radius_sender_generations", "radius_replay_high_water"):
            if name in changes:
                self.put(name, changes[name])
        for fingerprint, value in changes.get("das_put", {}).items():
            encrypted = self.cipher.encrypt(json.dumps(value).encode())
            self.db.execute("INSERT INTO radius_das VALUES (?, ?)", (fingerprint, encrypted))
        self.db.executemany("DELETE FROM radius_das WHERE fingerprint=?", [(key,) for key in changes.get("das_delete", ())])

    def events(self):
        return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM events ORDER BY id")]

    def engine_boot(self, increment=1):
        with self.transaction():
            identity = self.get("engine_identity")
            if identity is None:
                # RFC 3411: first bit clear, administratively unique 12-octet ID.
                identity = (bytes([0x40]) + os.urandom(11)).hex()
            boots = self.get("engine_boots", 0) + increment
            if boots >= 2147483647:
                raise RuntimeError("SNMP engine boot counter exhausted; replace engine identity administratively")
            self.put("engine_identity", identity)
            self.put("engine_boots", boots)
        return bytes.fromhex(identity), boots

    def delete_switch_data(self, switch_id: str):
        """Remove all persisted state for a switch inside the active transaction."""
        self.require_healthy()
        prefix = f"sw:{switch_id}:"
        self.db.execute("DELETE FROM kv WHERE key LIKE ?", (prefix + "%",))
        self.db.execute("DELETE FROM switch_events WHERE switch_id = ?", (switch_id,))
        self.db.execute("DELETE FROM switch_radius_das WHERE switch_id = ?", (switch_id,))

    def scoped(self, switch_id: str):
        """Return a per-switch ScopedStore namespace backed by this Store."""
        return ScopedStore(self, switch_id)

    def close(self):
        self.db.close()
        self.closed = True


class ScopedStore:
    """Per-switch encrypted SQLite namespace backed by the shared Store connection."""

    def __init__(self, parent: Store, switch_id: str):
        self.parent = parent
        self.switch_id = switch_id
        self.prefix = f"sw:{switch_id}:"
        self._format_v2 = False
        self._committed_kv = {}
        self._seen_rollback = parent._rollback_epoch
        self.last_event = parent.db.execute(
            "SELECT COALESCE(MAX(id), 0) FROM switch_events WHERE switch_id = ?", (switch_id,)
        ).fetchone()[0]

    @property
    def db(self):
        return self.parent.db

    @property
    def cipher(self):
        return self.parent.cipher

    @property
    def fault_reason(self):
        return self.parent.fault_reason

    @property
    def closed(self):
        return self.parent.closed

    def _sync_cache(self):
        if self._seen_rollback != self.parent._rollback_epoch:
            self._format_v2 = False
            self._committed_kv.clear()
            self._seen_rollback = self.parent._rollback_epoch

    def require_healthy(self):
        self.parent.require_healthy()

    def get(self, key, default=None):
        return self.parent.get(self.prefix + key, default)

    def put(self, key, value):
        self._sync_cache()
        if key in ("configuration_format", "lab_configuration", "startup_configuration", "startup_revision"):
            self._format_v2 = False
        self._committed_kv.pop(key, None)
        self.parent.put(self.prefix + key, value)

    @contextmanager
    def transaction(self):
        with self.parent.transaction():
            yield

    def configuration_format(self):
        names = tuple(self.prefix + k for k in (
            "configuration_format", "lab_configuration", "startup_configuration", "startup_revision"
        ))
        placeholders = ",".join("?" for _ in names)
        keys = {row[0][len(self.prefix):] for row in self.db.execute(
            f"SELECT key FROM kv WHERE key IN ({placeholders})", names
        )}
        if not keys:
            return None
        if keys != {"configuration_format", "lab_configuration", "startup_configuration", "startup_revision"}:
            raise ValueError("Incomplete stored configuration")
        version = self.get("configuration_format")
        if type(version) is not int or version not in (1, 2):
            raise ValueError("Invalid stored configuration format")
        return version

    def load(self):
        self.require_healthy()
        version = self.configuration_format()
        if version is not None:
            revision = self.get("startup_revision")
            if type(revision) is not int or revision < 0:
                raise ValueError("Invalid startup revision")
            return compose_configuration(self.get("lab_configuration"), self.get("startup_configuration"), legacy=version == 1)
        raw = self.get("configuration")
        if raw is not None:
            if "views" not in raw:
                raw = {**raw, "views": {key: view.model_dump() for key, view in default_views(legacy=True).items()}}
            try:
                Identity.model_validate(raw["switch"]["identity"])
            except ValidationError:
                self.startup_warning = "Invalid saved identity was disabled. Configure a valid system object ID to enable SNMP."
                raw["switch"]["identity"] = Identity().model_dump()
            return Configuration.model_validate(raw)
        return None

    def commit(self, state, idempotency, durable=True, radius_metadata=None, save_startup=False, extra_kv=None):
        self._sync_cache()
        encoded_updates = {}
        with self.transaction():
            initial = (not self._format_v2) and (self.configuration_format() != 2)
            if initial or durable:
                lab, logical = split_configuration(state.cfg)
                self.put("lab_configuration", lab)
            if initial or save_startup:
                self.put("startup_configuration", state.startup if state.startup else logical)
                self.put("startup_revision", state.startup_revision)
            if initial:
                self.put("configuration_format", 2)
                self.db.execute("DELETE FROM kv WHERE key = ?", (self.prefix + "configuration",))
            kv_pairs = (
                ("configuration_revision", state.configuration_revision),
                ("revision", state.revision),
                ("idempotency", idempotency),
                ("outbox", state.outbox),
                ("radius_accounting_outbox", state.accounting_outbox),
                ("radius_accounting_sequence", state.accounting_sequence),
                ("radius_accounting_drops", state.accounting_drops),
            )
            for key, value in kv_pairs:
                encoded = json.dumps(value)
                if initial or durable or self._committed_kv.get(key) != encoded:
                    self.put(key, value)
                    encoded_updates[key] = encoded
            if radius_metadata:
                self._radius_metadata(radius_metadata)
            new_events = [(self.switch_id, e["id"], json.dumps(e)) for e in state.events if e["id"] > self.last_event]
            if new_events:
                self.db.executemany("INSERT INTO switch_events VALUES (?, ?, ?)", new_events)
                self.db.execute(
                    "DELETE FROM switch_events WHERE switch_id = ? AND id < ?",
                    (self.switch_id, max(0, state.event_id - 2000)),
                )
            if extra_kv:
                for key, value in extra_kv.items():
                    self.parent.put(key, value)
        self._format_v2 = True
        self._committed_kv.update(encoded_updates)
        self.last_event = state.event_id

    def radius_decisions(self):
        rows = self.db.execute(
            "SELECT fingerprint, value FROM switch_radius_das WHERE switch_id = ? LIMIT 4097", (self.switch_id,)
        ).fetchall()
        if len(rows) > 4096:
            raise ValueError("Dynamic authorization receipt capacity exceeded")
        return {fingerprint: json.loads(self.cipher.decrypt(value)) for fingerprint, value in rows}

    def _radius_metadata(self, changes):
        for name in ("radius_sender_generations", "radius_replay_high_water"):
            if name in changes:
                self.put(name, changes[name])
        for fingerprint, value in changes.get("das_put", {}).items():
            encrypted = self.cipher.encrypt(json.dumps(value).encode())
            self.db.execute("INSERT INTO switch_radius_das VALUES (?, ?, ?)", (self.switch_id, fingerprint, encrypted))
        self.db.executemany(
            "DELETE FROM switch_radius_das WHERE switch_id = ? AND fingerprint = ?",
            [(self.switch_id, key) for key in changes.get("das_delete", ())],
        )

    def events(self):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT data FROM switch_events WHERE switch_id = ? ORDER BY id", (self.switch_id,)
        )]

    def engine_boot(self, increment=1):
        with self.transaction():
            identity = self.get("engine_identity")
            if identity is None:
                identity = (bytes([0x40]) + os.urandom(11)).hex()
            boots = self.get("engine_boots", 0) + increment
            if boots >= 2147483647:
                raise RuntimeError("SNMP engine boot counter exhausted; replace engine identity administratively")
            self.put("engine_identity", identity)
            self.put("engine_boots", boots)
        return bytes.fromhex(identity), boots

    def close(self):
        # Per-switch scopes do not close the shared parent SQLite connection.
        pass
