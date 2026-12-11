"""Local WebUI accounts, APIC inventory, and encrypted automation credentials."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.fernet import Fernet

import inventory


def password_hash(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Use a WebUI password of at least 12 characters")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000)
    return f"{salt}${digest.hex()}"


def password_matches(password: str, encoded: str) -> bool:
    salt, expected = encoded.split("$")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000)
    return hmac.compare_digest(digest.hex(), expected)


def normalize_apic(address: str) -> str:
    address = address.strip()
    parsed = urlsplit(address if "://" in address else "https://" + address)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or any(character.isspace() for character in address)):
        raise ValueError("Enter an APIC hostname or IP, optionally with https:// and a port")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Invalid APIC port") from exc
    return parsed.netloc.lower()


PLATFORM_FAMILIES = ("cloud-scale", "silicon-one")


def normalize_switch_model(value: str) -> str:
    model = (value or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_.-]{0,63}", model):
        raise ValueError("Enter a switch model such as N9K-C9336C-FX2 (letters, digits, '.', '_' or '-')")
    return model


def normalize_dns_domain(value: str) -> str:
    value = value.strip().strip(".").lower()
    if value and (len(value) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                        for label in value.split("."))):
        raise ValueError("DNS Domain must be a domain name, without a URL, port, or spaces")
    return value


def profile_credential_values(existing: dict, username: str, password: str,
                              rescue_password: str = "", target_changed: bool = False,
                              domain: str | None = None) -> dict:
    username = username.strip()
    values = {} if target_changed else existing.copy()
    if password:
        if not username:
            raise ValueError("Username is required with a password")
        values.update(username=username, password=password)
    elif username != existing.get("username", ""):
        if username:
            raise ValueError("Enter a password for the changed username")
        values.pop("username", None)
        values.pop("password", None)
    if rescue_password:
        values["rescue_password"] = rescue_password
    if domain is not None:
        domain = domain.strip() or "local"
        if any(ord(character) < 32 or character in "\\:" for character in domain):
            raise ValueError("A valid Login domain is required")
        values["domain"] = domain
    return values


class ProfileStore:
    def __init__(self, directory: Path, key_file: Path):
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        key = os.getenv("DC_AUTOMATION_KEY")
        if not key:
            key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                descriptor = os.open(key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if key_file.stat().st_mode & 0o077:
                    raise ValueError("Vault key file must have permissions 0600")
            else:
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(Fernet.generate_key())
            key = key_file.read_text(encoding="ascii").strip()
        self.cipher = Fernet(key.encode())
        self.storage_secret = hmac.new(key.encode(), b"nicegui-session", "sha256").hexdigest()
        self.path = directory / "profiles.sqlite3"
        descriptor = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
        self.path.chmod(0o600)
        with self.connection() as database:
            database.executescript("""
                CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS apics (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, address TEXT NOT NULL,
                    verify_tls INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS credentials (
                    owner TEXT NOT NULL, scope TEXT NOT NULL, encrypted BLOB NOT NULL,
                    PRIMARY KEY (owner, scope));
                CREATE TABLE IF NOT EXISTS aci_command_lists (
                    apic_id TEXT PRIMARY KEY, commands TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS oidc_secrets (
                    name TEXT PRIMARY KEY, encrypted BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS oidc_identities (
                    issuer TEXT NOT NULL, subject TEXT NOT NULL, username TEXT NOT NULL UNIQUE,
                    preferred_username TEXT NOT NULL, display_name TEXT NOT NULL,
                    PRIMARY KEY (issuer, subject));
                CREATE TABLE IF NOT EXISTS switch_platforms (
                    model TEXT PRIMARY KEY, family TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS inventory_devices (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, address TEXT NOT NULL,
                    vendor TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', serial TEXT NOT NULL DEFAULT '',
                    os TEXT NOT NULL DEFAULT '', fabric TEXT NOT NULL DEFAULT '', credential TEXT NOT NULL DEFAULT '',
                    fallback TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'Manual',
                    source_id TEXT NOT NULL DEFAULT '', extra TEXT NOT NULL DEFAULT '{}', UNIQUE (kind, name));
                CREATE TABLE IF NOT EXISTS console_connections (
                    id TEXT PRIMARY KEY, console_id TEXT NOT NULL, port TEXT NOT NULL, item_kind TEXT NOT NULL,
                    item_id TEXT NOT NULL DEFAULT '', item_name TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
                    UNIQUE (console_id, port));
                CREATE TABLE IF NOT EXISTS nexus_dashboards (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, address TEXT NOT NULL,
                    domain TEXT NOT NULL, verify_tls INTEGER NOT NULL);
            """)
            columns = {row["name"] for row in database.execute("PRAGMA table_info(users)")}
            for name, declaration in (("role", "TEXT NOT NULL DEFAULT 'operator'"),
                                      ("auth_version", "INTEGER NOT NULL DEFAULT 0"),
                                      ("theme", "TEXT NOT NULL DEFAULT 'light'")):
                if name not in columns:
                    database.execute(f"ALTER TABLE users ADD COLUMN {name} {declaration}")
            if "role" not in columns:
                database.execute("UPDATE users SET role = 'admin' WHERE rowid = (SELECT MIN(rowid) FROM users)")
            if "line" not in {row["name"] for row in database.execute("PRAGMA table_info(console_connections)")}:
                database.execute("ALTER TABLE console_connections ADD COLUMN line TEXT NOT NULL DEFAULT ''")
            if "fallback" not in {row["name"] for row in database.execute("PRAGMA table_info(inventory_devices)")}:
                database.execute("ALTER TABLE inventory_devices ADD COLUMN fallback TEXT NOT NULL DEFAULT ''")
            apic_columns = {row["name"] for row in database.execute("PRAGMA table_info(apics)")}
            if "domain" not in apic_columns:
                database.execute("ALTER TABLE apics ADD COLUMN domain TEXT NOT NULL DEFAULT 'local'")
            if not database.execute("SELECT 1 FROM settings WHERE key = 'dns_domain'").fetchone():
                apic_columns = {row["name"] for row in database.execute("PRAGMA table_info(apics)")}
                domains = sorted({normalize_dns_domain(row["dns_suffix"])
                                  for row in database.execute("SELECT dns_suffix FROM apics WHERE dns_suffix != ''")}) if "dns_suffix" in apic_columns else []
                database.execute("INSERT INTO settings VALUES ('dns_domain', ?)", (domains[0] if len(domains) == 1 else "",))
                if len(domains) > 1:
                    database.execute("INSERT INTO settings VALUES ('dns_domain_conflicts', ?)", (json.dumps(domains),))

    @contextmanager
    def connection(self):
        database = sqlite3.connect(self.path, timeout=10)
        database.row_factory = sqlite3.Row
        try:
            with database:
                yield database
        finally:
            database.close()

    def add_user(self, username: str, password: str) -> None:
        if not username.strip():
            raise ValueError("WebUI username is required")
        encoded = password_hash(password)
        with self.connection() as database:
            database.execute("""INSERT INTO users (username, password, role) VALUES (?, ?, 'admin')
                ON CONFLICT(username) DO UPDATE SET password=excluded.password,
                auth_version=users.auth_version+1""", (username.strip(), encoded))

    def user(self, username: str) -> dict:
        with self.connection() as database:
            row = database.execute("SELECT username, role, auth_version, theme FROM users WHERE username = ?",
                                   (username,)).fetchone()
        return dict(row) if row else {}

    def users(self, actor: str) -> list[dict]:
        with self.connection() as database:
            self.require_admin(database, actor)
            return [dict(row) for row in database.execute("SELECT username, role FROM users ORDER BY username")]

    @staticmethod
    def require_admin(database, actor: str) -> None:
        row = database.execute("SELECT role FROM users WHERE username = ?", (actor,)).fetchone()
        if not row or row["role"] != "admin":
            raise ValueError("Administrator access is required to manage users")

    def create_user(self, actor: str, username: str, password: str, role: str = "operator") -> None:
        with self.connection() as database:
            self.require_admin(database, actor)
            if not username.strip() or role not in ("operator", "admin"):
                raise ValueError("A username and valid account role are required")
            encoded = password_hash(password)
            try:
                database.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                                 (username.strip(), encoded, role))
            except sqlite3.IntegrityError:
                raise ValueError("That username already exists") from None

    def change_password(self, username: str, current: str, new: str, confirmation: str) -> int:
        if new != confirmation:
            raise ValueError("New passwords do not match")
        with self.connection() as database:
            row = database.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
            if not row or not password_matches(current, row["password"]):
                raise ValueError("Current password is incorrect")
            if password_matches(new, row["password"]):
                raise ValueError("Choose a different password")
            encoded = password_hash(new)
            updated = database.execute("""UPDATE users SET password = ?, auth_version = auth_version + 1
                WHERE username = ? AND password = ?""", (encoded, username, row["password"]))
            if not updated.rowcount:
                raise ValueError("Password changed in another session; sign in again")
            return database.execute("SELECT auth_version FROM users WHERE username = ?", (username,)).fetchone()["auth_version"]

    def reset_password(self, actor: str, username: str, new: str, confirmation: str) -> int:
        with self.connection() as database:
            self.require_admin(database, actor)
            if username == actor:
                raise ValueError("Use Change password to change your own password")
            row = database.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
            if not row:
                raise ValueError("That user account does not exist")
            if database.execute("SELECT 1 FROM oidc_identities WHERE username = ?", (username,)).fetchone():
                raise ValueError("Corporate passwords must be changed through the identity provider")
            if new != confirmation:
                raise ValueError("New passwords do not match")
            if password_matches(new, row["password"]):
                raise ValueError("Choose a different password")
            encoded = password_hash(new)
            updated = database.execute("""UPDATE users SET password = ?, auth_version = auth_version + 1
                WHERE username = ? AND password = ?""", (encoded, username, row["password"]))
            if not updated.rowcount:
                raise ValueError("Password changed in another session; try again")
            return database.execute("SELECT auth_version FROM users WHERE username = ?", (username,)).fetchone()["auth_version"]

    def set_theme(self, username: str, theme: str) -> None:
        if theme not in ("light", "dark"):
            raise ValueError("Unknown theme")
        with self.connection() as database:
            database.execute("UPDATE users SET theme = ? WHERE username = ?", (theme, username))

    def authenticate(self, username: str, password: str) -> bool:
        return bool(self.login_account(username, password))

    def login_account(self, username: str, password: str) -> dict:
        with self.connection() as database:
            row = database.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        fallback = "00" * 16 + "$" + "00" * 32
        matches = password_matches(password, row["password"] if row else fallback)
        return {key: row[key] for key in ("username", "role", "auth_version", "theme")} if row and matches else {}

    def has_users(self) -> bool:
        with self.connection() as database:
            return bool(database.execute("SELECT 1 FROM users LIMIT 1").fetchone())

    def oidc_settings(self) -> dict:
        with self.connection() as database:
            row = database.execute("SELECT value FROM settings WHERE key = 'oidc_config'").fetchone()
            secret = database.execute("SELECT 1 FROM oidc_secrets WHERE name = 'client_secret'").fetchone()
        config = json.loads(row["value"]) if row else {
            "enabled": False, "issuer": "", "client_id": "",
            "admin_groups": [], "operator_groups": [],
        }
        config["client_secret_saved"] = bool(secret)
        return config

    def save_oidc_settings(self, actor: str, issuer: str, client_id: str, client_secret: str,
                           admin_groups: str, operator_groups: str, enabled: bool) -> dict:
        from oidc_auth import validate_oidc_config

        config = validate_oidc_config(issuer, client_id, admin_groups, operator_groups, enabled)
        if len(client_secret) > 4096:
            raise ValueError("OIDC client secret is too long")
        with self.connection() as database:
            self.require_admin(database, actor)
            existing_secret = database.execute(
                "SELECT 1 FROM oidc_secrets WHERE name = 'client_secret'").fetchone()
            if config["enabled"] and not client_secret and not existing_secret:
                raise ValueError("Enter the OIDC client secret before enabling corporate sign-in")
            if client_secret:
                encrypted = self.cipher.encrypt(client_secret.encode())
                database.execute("INSERT OR REPLACE INTO oidc_secrets VALUES ('client_secret', ?)", (encrypted,))
            database.execute("INSERT OR REPLACE INTO settings VALUES ('oidc_config', ?)",
                             (json.dumps(config),))
        return {**config, "client_secret_saved": True if client_secret else bool(existing_secret)}

    def oidc_client_secret(self) -> str:
        with self.connection() as database:
            row = database.execute("SELECT encrypted FROM oidc_secrets WHERE name = 'client_secret'").fetchone()
        return self.cipher.decrypt(row["encrypted"]).decode() if row else ""

    def login_oidc(self, issuer: str, subject: str, preferred_username: str,
                   display_name: str, role: str) -> dict:
        if not issuer or not subject or role not in ("admin", "operator"):
            raise ValueError("OIDC identity is missing required claims")
        issuer = issuer.rstrip("/")
        preferred_username = preferred_username.strip()[:128]
        display_name = display_name.strip()[:128] or preferred_username
        identity_hash = hashlib.sha256(f"{issuer}\0{subject}".encode()).hexdigest()[:24]
        with self.connection() as database:
            identity = database.execute(
                "SELECT username FROM oidc_identities WHERE issuer = ? AND subject = ?",
                (issuer, subject)).fetchone()
            if identity:
                username = identity["username"]
                user = database.execute("SELECT role, auth_version, theme FROM users WHERE username = ?",
                                        (username,)).fetchone()
                if not user:
                    raise ValueError("Linked OIDC account is missing")
                version = user["auth_version"] + (user["role"] != role)
                database.execute("UPDATE users SET role = ?, auth_version = ? WHERE username = ?",
                                 (role, version, username))
                user = database.execute("SELECT role, auth_version, theme FROM users WHERE username = ?",
                                        (username,)).fetchone()
                database.execute("UPDATE oidc_identities SET preferred_username = ?, display_name = ? "
                                 "WHERE issuer = ? AND subject = ?",
                                 (preferred_username, display_name, issuer, subject))
            else:
                username = preferred_username
                if not username or any(ord(character) < 32 for character in username):
                    username = "oidc-" + identity_hash
                if database.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                    username = "oidc-" + identity_hash
                encoded = password_hash(secrets.token_urlsafe(48))
                database.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                                 (username, encoded, role))
                database.execute("INSERT INTO oidc_identities VALUES (?, ?, ?, ?, ?)",
                                 (issuer, subject, username, preferred_username, display_name))
                user = database.execute("SELECT role, auth_version, theme FROM users WHERE username = ?",
                                        (username,)).fetchone()
            return {"username": username, "role": user["role"],
                    "auth_version": user["auth_version"], "theme": user["theme"],
                    "display_name": display_name}

    def switch_platforms(self) -> dict[str, str]:
        with self.connection() as database:
            return {row["model"]: row["family"] for row in database.execute(
                "SELECT model, family FROM switch_platforms ORDER BY model")}

    def set_switch_platform(self, model: str, family: str) -> str:
        model = normalize_switch_model(model)
        if family not in PLATFORM_FAMILIES:
            raise ValueError("Platform must be Cloud Scale or Silicon One")
        with self.connection() as database:
            database.execute("INSERT OR REPLACE INTO switch_platforms VALUES (?, ?)", (model, family))
        return model

    def add_switch_platforms(self, models: list[str]) -> list[str]:
        """Add models that are not listed yet as Cloud Scale; existing choices are never changed."""
        added = []
        with self.connection() as database:
            for model in dict.fromkeys(normalize_switch_model(value) for value in models):
                if database.execute("INSERT OR IGNORE INTO switch_platforms VALUES (?, 'cloud-scale')",
                                    (model,)).rowcount:
                    added.append(model)
        return added

    def delete_switch_platform(self, model: str) -> None:
        with self.connection() as database:
            database.execute("DELETE FROM switch_platforms WHERE model = ?", (normalize_switch_model(model),))

    # ---- Device inventory (shared by all WebUI users) -------------------------------------------------

    @staticmethod
    def _device(row) -> dict:
        device = dict(row)
        device["extra"] = json.loads(device.get("extra") or "{}")
        return device

    def devices(self, kind: str) -> list[dict]:
        if kind not in inventory.KINDS:
            raise ValueError("Unknown inventory type")
        with self.connection() as database:
            rows = database.execute("SELECT * FROM inventory_devices WHERE kind = ? ORDER BY name COLLATE NOCASE",
                                    (kind,)).fetchall()
        return [self._device(row) for row in rows]

    def device(self, device_id: str) -> dict | None:
        with self.connection() as database:
            row = database.execute("SELECT * FROM inventory_devices WHERE id = ?", (device_id,)).fetchone()
        return self._device(row) if row else None

    def save_device(self, kind: str, values: dict, device_id: str | None = None, source: str = "Manual",
                    source_id: str = "") -> str:
        device = inventory.clean_device(kind, values)
        with self.connection() as database:
            try:
                if device_id:
                    current = database.execute("SELECT source, source_id FROM inventory_devices WHERE id = ? AND kind = ?",
                                               (device_id, kind)).fetchone()
                    if not current:
                        raise ValueError("That device no longer exists")
                    database.execute(
                        """UPDATE inventory_devices SET name=?, address=?, vendor=?, model=?, serial=?, os=?, fabric=?,
                           credential=?, fallback=?, notes=?, extra=? WHERE id = ?""",
                        (device["name"], device["address"], device["vendor"], device["model"], device["serial"],
                         device["os"], device["fabric"], device["credential"], device["fallback"], device["notes"],
                         json.dumps(device["extra"]), device_id))
                    return device_id
                device_id = uuid4().hex
                database.execute(
                    """INSERT INTO inventory_devices (id, kind, name, address, vendor, model, serial, os, fabric,
                       credential, fallback, notes, source, source_id, extra) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (device_id, kind, device["name"], device["address"], device["vendor"], device["model"],
                     device["serial"], device["os"], device["fabric"], device["credential"], device["fallback"],
                     device["notes"], source, source_id, json.dumps(device["extra"])))
                return device_id
            except sqlite3.IntegrityError:
                raise ValueError(f"A {inventory.KIND_SINGULAR[kind]} named "
                                 f"{device['name']!r} already exists") from None

    def delete_devices(self, device_ids: list[str]) -> None:
        with self.connection() as database:
            for device_id in device_ids:
                database.execute("DELETE FROM console_connections WHERE console_id = ?", (device_id,))
                database.execute("UPDATE console_connections SET item_id = '' WHERE item_id = ?", (device_id,))
                database.execute("DELETE FROM inventory_devices WHERE id = ?", (device_id,))

    def import_devices(self, kind: str, rows: list[dict], source: str = "Upload", source_id: str = "") -> dict:
        """Add or update devices. Existing devices are matched by serial number, else by name; credentials and notes
        you set are kept unless the row supplies a value."""
        result = {"added": 0, "updated": 0, "errors": []}
        for row in rows:
            try:
                device = inventory.clean_device(kind, row)
            except ValueError as error:
                result["errors"].append(f"{row.get('name', '?')}: {error}")
                continue
            origin = row.get("source") or source
            origin_id = row.get("source_id") or source_id
            with self.connection() as database:
                existing = None
                if device["serial"]:
                    existing = database.execute("SELECT * FROM inventory_devices WHERE kind = ? AND serial = ? "
                                                "AND serial != ''", (kind, device["serial"])).fetchone()
                if existing is None:
                    existing = database.execute("SELECT * FROM inventory_devices WHERE kind = ? AND name = ? "
                                                "COLLATE NOCASE", (kind, device["name"])).fetchone()
                    if existing and device["serial"] and existing["serial"] and existing["serial"] != device["serial"]:
                        device["name"] = f"{device['name']} ({device['fabric'] or device['serial']})"[:64]
                        existing = database.execute("SELECT * FROM inventory_devices WHERE kind = ? AND name = ? "
                                                    "COLLATE NOCASE", (kind, device["name"])).fetchone()
                if existing:
                    merged = {key: device[key] or existing[key] for key in
                              ("vendor", "model", "serial", "os", "fabric", "credential", "fallback", "notes")}
                    extra = {**json.loads(existing["extra"] or "{}"), **device["extra"]}
                    conflict = database.execute("SELECT 1 FROM inventory_devices WHERE kind = ? AND name = ? "
                                                "COLLATE NOCASE AND id != ?", (kind, device["name"],
                                                                               existing["id"])).fetchone()
                    name = existing["name"] if conflict else device["name"]
                    database.execute(
                        """UPDATE inventory_devices SET name=?, address=?, vendor=?, model=?, serial=?, os=?, fabric=?,
                           credential=?, fallback=?, notes=?, source=?, source_id=?, extra=? WHERE id = ?""",
                        (name, device["address"], merged["vendor"], merged["model"], merged["serial"], merged["os"],
                         merged["fabric"], merged["credential"], merged["fallback"], merged["notes"], origin, origin_id,
                         json.dumps(extra), existing["id"]))
                    result["updated"] += 1
                else:
                    database.execute(
                        """INSERT INTO inventory_devices (id, kind, name, address, vendor, model, serial, os, fabric,
                           credential, fallback, notes, source, source_id, extra)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (uuid4().hex, kind, device["name"], device["address"], device["vendor"], device["model"],
                         device["serial"], device["os"], device["fabric"], device["credential"], device["fallback"],
                         device["notes"], origin, origin_id, json.dumps(device["extra"])))
                    result["added"] += 1
        return result

    def connections(self, console_id: str | None = None) -> list[dict]:
        query = """SELECT c.*, s.name AS console_name FROM console_connections c
                   JOIN inventory_devices s ON s.id = c.console_id"""
        with self.connection() as database:
            rows = (database.execute(query + " WHERE c.console_id = ? ORDER BY c.port", (console_id,)) if console_id
                    else database.execute(query + " ORDER BY s.name COLLATE NOCASE, c.port")).fetchall()
        return [dict(row) for row in rows]

    def _resolve_item(self, database, values: dict) -> tuple[str, str]:
        if values["item_kind"] == "other":
            return "", values["item"]
        row = database.execute("SELECT id, name FROM inventory_devices WHERE kind = ? AND name = ? COLLATE NOCASE",
                               (values["item_kind"], values["item"])).fetchone()
        if not row:
            raise ValueError(f"{values['item']!r} is not in the {values['item_kind']} inventory")
        return row["id"], row["name"]

    def save_connection(self, console_id: str, values: dict, connection_id: str | None = None) -> str:
        connection = inventory.clean_connection(values)
        with self.connection() as database:
            server = database.execute("SELECT extra FROM inventory_devices WHERE id = ? AND kind = 'console_server'",
                                      (console_id,)).fetchone()
            if not server:
                raise ValueError("Select a console server")
            extra = json.loads(server["extra"] or "{}")
            if extra.get("type") == "Cisco terminal server" or extra.get("protocol") == "telnet":
                if not (connection["port"].isdigit() and 1 <= int(connection["port"]) <= 65535):
                    raise ValueError("For a Cisco terminal server, or any console server used over Telnet, the Port is "
                                     "the TCP port that reaches the line (for example 3003 or 2001)")
            item_id, item_name = self._resolve_item(database, connection)
            try:
                if connection_id:
                    database.execute("UPDATE console_connections SET port=?, line=?, item_kind=?, item_id=?, "
                                     "item_name=?, notes=? WHERE id = ? AND console_id = ?",
                                     (connection["port"], connection["line"], connection["item_kind"], item_id,
                                      item_name, connection["notes"], connection_id, console_id))
                    return connection_id
                connection_id = uuid4().hex
                database.execute("INSERT INTO console_connections (id, console_id, port, line, item_kind, item_id, "
                                 "item_name, notes) VALUES (?,?,?,?,?,?,?,?)",
                                 (connection_id, console_id, connection["port"], connection["line"],
                                  connection["item_kind"], item_id, item_name, connection["notes"]))
                return connection_id
            except sqlite3.IntegrityError:
                raise ValueError(f"Port {connection['port']} is already used on this console server") from None

    def delete_connections(self, connection_ids: list[str]) -> None:
        with self.connection() as database:
            for connection_id in connection_ids:
                database.execute("DELETE FROM console_connections WHERE id = ?", (connection_id,))

    def import_connections(self, rows: list[dict]) -> dict:
        result = {"added": 0, "updated": 0, "errors": []}
        for row in rows:
            label = f"Row {row.get('_row', '?')}"
            with self.connection() as database:
                server = database.execute("SELECT id FROM inventory_devices WHERE kind = 'console_server' AND "
                                          "name = ? COLLATE NOCASE", ((row.get("console_server") or "").strip(),)
                                          ).fetchone()
            if not server:
                result["errors"].append(f"{label}: console server {row.get('console_server', '')!r} is not in the inventory")
                continue
            try:
                port = inventory.clean_connection(row)["port"]
                existing = next((item for item in self.connections(server["id"]) if item["port"] == port), None)
                self.save_connection(server["id"], row, existing["id"] if existing else None)
                result["updated" if existing else "added"] += 1
            except ValueError as error:
                result["errors"].append(f"{label}: {error}")
        return result

    # ---- Credential defaults and named credential sets (private to each WebUI user) --------------------

    def category_credentials(self, owner: str, category: str) -> dict:
        if category not in inventory.CREDENTIAL_CATEGORIES:
            raise ValueError("Unknown credential category")
        return self.credentials(owner, "cred-default:" + category)

    def save_category_credentials(self, owner: str, category: str, username: str, password: str,
                                  enable_password: str = "", fallback_username: str = "",
                                  fallback_password: str = "") -> dict:
        existing = self.category_credentials(owner, category)
        username, fallback_username = username.strip(), fallback_username.strip()
        if not username:
            raise ValueError("Enter a username")
        if not password and username != existing.get("username"):
            raise ValueError("Enter a password for the changed username")
        values = {"username": username, "password": password or existing.get("password", "")}
        enable = enable_password or existing.get("enable_password", "")
        if enable:
            values["enable_password"] = enable
        if fallback_username:
            if not fallback_password and fallback_username != existing.get("fallback_username"):
                raise ValueError("Enter a password for the fallback username")
            values["fallback_username"] = fallback_username
            values["fallback_password"] = fallback_password or existing.get("fallback_password", "")
        self.save_credentials(owner, "cred-default:" + category, values)
        return values

    def forget_category_credentials(self, owner: str, category: str) -> None:
        self.forget_credentials(owner, "cred-default:" + category)

    def credential_sets(self, owner: str) -> dict[str, dict]:
        return self.credentials(owner, "cred-sets").get("sets", {})

    def credential_set_by_name(self, owner: str, name: str) -> dict:
        return next((values for values in self.credential_sets(owner).values()
                     if values["name"].casefold() == name.casefold()), {})

    def save_credential_set(self, owner: str, name: str, username: str, password: str,
                            enable_password: str = "", set_id: str | None = None) -> str:
        name, username = name.strip(), username.strip()
        if not inventory.SET_NAME_RE.fullmatch(name):
            raise ValueError("Name the set with letters, digits, '.', '_', '-' or spaces (up to 48 characters)")
        if not username:
            raise ValueError("Enter a username")
        sets = self.credential_sets(owner)
        if any(values["name"].casefold() == name.casefold() and key != set_id for key, values in sets.items()):
            raise ValueError(f"A credential set named {name!r} already exists")
        previous = sets.get(set_id, {}) if set_id else {}
        if set_id and not previous:
            raise ValueError("That credential set no longer exists")
        if not password and (not previous or previous.get("username") != username):
            raise ValueError("Enter a password" if not previous else "Enter a password for the changed username")
        values = {"name": name, "username": username, "password": password or previous["password"]}
        enable = enable_password or previous.get("enable_password", "")
        if enable:
            values["enable_password"] = enable
        set_id = set_id or uuid4().hex
        sets[set_id] = values
        self.save_credentials(owner, "cred-sets", {"sets": sets})
        return set_id

    def delete_credential_set(self, owner: str, set_id: str) -> None:
        sets = self.credential_sets(owner)
        sets.pop(set_id, None)
        self.save_credentials(owner, "cred-sets", {"sets": sets})

    def apics(self) -> list[dict]:
        with self.connection() as database:
            return [dict(row) for row in database.execute("SELECT id, name, address, verify_tls, domain FROM apics ORDER BY name")]

    def dns_domain(self) -> str:
        with self.connection() as database:
            return database.execute("SELECT value FROM settings WHERE key = 'dns_domain'").fetchone()["value"]

    def dns_domain_conflicts(self) -> list[str]:
        with self.connection() as database:
            row = database.execute("SELECT value FROM settings WHERE key = 'dns_domain_conflicts'").fetchone()
        return json.loads(row["value"]) if row else []

    def set_dns_domain(self, value: str) -> None:
        domain = normalize_dns_domain(value)
        with self.connection() as database:
            database.execute("INSERT OR REPLACE INTO settings VALUES ('dns_domain', ?)", (domain,))
            database.execute("DELETE FROM settings WHERE key = 'dns_domain_conflicts'")

    def save_apic(self, name: str, address: str, verify_tls: bool = True,
                  profile_id: str | None = None, domain: str | None = None) -> str:
        if not name.strip():
            raise ValueError("APIC display name is required")
        address = normalize_apic(address)
        profile_id = profile_id or uuid4().hex
        with self.connection() as database:
            previous = database.execute("SELECT address, domain, verify_tls FROM apics WHERE id = ?", (profile_id,)).fetchone()
            domain = domain.strip() if domain is not None else previous["domain"] if previous else "local"
            if not domain or any(ord(character) < 32 or character in "\\:" for character in domain):
                raise ValueError("A valid APIC Login domain is required")
            if previous and (previous["address"], previous["domain"], previous["verify_tls"]) != (address, domain, int(verify_tls)):
                database.execute("DELETE FROM credentials WHERE scope = ?", ("aci:" + profile_id,))
            database.execute("""INSERT INTO apics (id, name, address, verify_tls, domain) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name,
                address=excluded.address, verify_tls=excluded.verify_tls, domain=excluded.domain""",
                (profile_id, name.strip(), address, int(verify_tls), domain))
        return profile_id

    def delete_apic(self, profile_id: str) -> None:
        with self.connection() as database:
            database.execute("DELETE FROM apics WHERE id = ?", (profile_id,))
            database.execute("DELETE FROM credentials WHERE scope = ?", ("aci:" + profile_id,))
            database.execute("DELETE FROM aci_command_lists WHERE apic_id = ?", (profile_id,))

    def dashboards(self) -> list[dict]:
        with self.connection() as database:
            return [dict(row) for row in database.execute("SELECT * FROM nexus_dashboards ORDER BY name")]

    def save_dashboard(self, name: str, address: str, domain: str = "local", verify_tls: bool = True,
                       profile_id: str | None = None) -> str:
        if not name.strip() or not domain.strip() or any(ord(character) < 32 for character in domain):
            raise ValueError("Dashboard name and authentication domain are required")
        address = normalize_apic(address)
        domain = domain.strip()
        profile_id = profile_id or uuid4().hex
        with self.connection() as database:
            previous = database.execute("SELECT address, domain, verify_tls FROM nexus_dashboards WHERE id = ?",
                                        (profile_id,)).fetchone()
            if previous and (previous["address"], previous["domain"], previous["verify_tls"]) != (address, domain, int(verify_tls)):
                database.execute("DELETE FROM credentials WHERE scope = ?", ("nd-profile:" + profile_id,))
            database.execute("""INSERT INTO nexus_dashboards VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, address=excluded.address,
                domain=excluded.domain, verify_tls=excluded.verify_tls""",
                (profile_id, name.strip(), address, domain, int(verify_tls)))
        return profile_id

    def delete_dashboard(self, profile_id: str) -> None:
        with self.connection() as database:
            database.execute("DELETE FROM nexus_dashboards WHERE id = ?", (profile_id,))
            database.execute("DELETE FROM credentials WHERE scope = ?", ("nd-profile:" + profile_id,))

    def aci_commands(self, profile_id: str) -> dict[str, tuple[str, ...]]:
        from aci_ifstatus_common import upgraded_role_commands
        with self.connection() as database:
            row = database.execute("SELECT commands FROM aci_command_lists WHERE apic_id = ?", (profile_id,)).fetchone()
        return upgraded_role_commands(json.loads(row["commands"]) if row else None)

    def save_aci_commands(self, profile_id: str, commands: dict) -> None:
        from aci_ifstatus_common import validate_role_commands
        validated = validate_role_commands(commands)
        with self.connection() as database:
            if not database.execute("SELECT 1 FROM apics WHERE id = ?", (profile_id,)).fetchone():
                raise ValueError("Select an APIC before saving command lists")
            database.execute("INSERT OR REPLACE INTO aci_command_lists VALUES (?, ?)",
                             (profile_id, json.dumps(validated)))

    @staticmethod
    def credential_scope(kind: str, profile_id: str | None = None) -> str:
        if kind not in ("apic", "dashboard"):
            raise ValueError("Unknown credential group")
        if profile_id is None:
            return "aci-default" if kind == "apic" else "nd-default"
        return ("aci:" if kind == "apic" else "nd-profile:") + profile_id

    def shared_credentials(self, owner: str, kind: str) -> dict:
        return self.credentials(owner, self.credential_scope(kind))

    def effective_credentials(self, owner: str, kind: str, profile_id: str) -> dict:
        shared = self.shared_credentials(owner, kind)
        override = self.credentials(owner, self.credential_scope(kind, profile_id))
        if override.get("username") and override.get("username") != shared.get("username") and not override.get("password"):
            raise ValueError("The server override needs a password for its username")
        resolved = {**shared, **override}
        if resolved and ("domain" not in resolved or override.get("username") and "domain" not in override):
            with self.connection() as database:
                table = "apics" if kind == "apic" else "nexus_dashboards"
                profile = database.execute(f"SELECT domain FROM {table} WHERE id = ?", (profile_id,)).fetchone()
            resolved["domain"] = profile["domain"] if profile else "local"
        return resolved

    def save_credentials(self, owner: str, scope: str, values: dict) -> None:
        encrypted = self.cipher.encrypt(json.dumps(values).encode())
        with self.connection() as database:
            if not database.execute("SELECT 1 FROM users WHERE username = ?", (owner,)).fetchone():
                raise ValueError("Unknown WebUI account")
            database.execute("INSERT OR REPLACE INTO credentials VALUES (?, ?, ?)",
                             (owner, scope, encrypted))

    def credentials(self, owner: str, scope: str) -> dict:
        with self.connection() as database:
            row = database.execute("SELECT encrypted FROM credentials WHERE owner = ? AND scope = ?",
                                   (owner, scope)).fetchone()
        return json.loads(self.cipher.decrypt(row["encrypted"])) if row else {}

    def forget_credentials(self, owner: str, scope: str) -> None:
        with self.connection() as database:
            database.execute("DELETE FROM credentials WHERE owner = ? AND scope = ?", (owner, scope))