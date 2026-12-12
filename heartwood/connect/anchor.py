"""Shared custody-root validation and non-secret anchor-fingerprint derivation."""
from __future__ import annotations

import base64
import binascii
import os
import re
import secrets
import sqlite3
import stat
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..anchors import LocalFileAnchorSink, anchor_root_fingerprint
from ..key_custody import (
    KeyCustodian,
    LocalKmsCustodian,
    RawKeyCustodian,
    envelope_key_id,
    is_wrapped_key,
)

CUSTODY_ROOT_ENV = "HEARTWOOD_KEY_CUSTODY_ROOT_B64"
CUSTODY_KEY_ID_ENV = "HEARTWOOD_KEY_CUSTODY_KEY_ID"
ANCHOR_PATH_ENV = "HEARTWOOD_ANCHOR_PATH"
ANCHOR_FINGERPRINT_ENV = "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"
DEFAULT_ANCHOR_FILENAME = "audit-anchors.jsonl"

_CHAIN_ID_RE = re.compile(r"^chain_[0-9a-f]{32}$")
_FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_UNEXPANDED_ENV_REF_RE = re.compile(
    r"(?:\$\{[^}]*\}|\{env:[^}]*\}|\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)",
    re.IGNORECASE,
)
_STRICT_BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]+={0,2}|[A-Za-z0-9_-]+={0,2})")


class CustodyConfigError(ValueError):
    """Raised when custody environment or store custody configuration fails."""


class StoreNotInitializedError(ValueError):
    """Raised when a store does not yet have a persisted chain_id and init is disabled."""


def looks_like_unexpanded_env_ref(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if "${" in stripped and "}" in stripped:
        return True
    if "{env:" in stripped and "}" in stripped:
        return True
    return bool(_UNEXPANDED_ENV_REF_RE.fullmatch(stripped))


def _invalid_base64_root_error(raw_root: str) -> CustodyConfigError:
    """Return a secret-free error that calls out surrounding quotes or trailing line breaks."""
    stripped = raw_root.strip()
    has_linebreak = ("\r" in raw_root) or ("\n" in raw_root)
    has_edge_whitespace = raw_root != stripped
    has_quotes = bool(stripped) and (
        stripped[0] in ('"', "'") or stripped[-1] in ('"', "'")
    )
    if has_quotes and has_linebreak:
        return CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url: it has surrounding quotes "
            "and a trailing line break. Remove the quotes and trailing line break, and "
            "provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
        )
    if has_quotes and has_edge_whitespace:
        return CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url: it has surrounding quotes "
            "and leading/trailing whitespace. Remove the quotes and extra whitespace, and "
            "provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
        )
    if has_quotes:
        return CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url: it has surrounding quotes. "
            "Remove the quotes and provide a 32-byte base64url-encoded key "
            "(43 unpadded or 44 padded characters)."
        )
    if has_linebreak:
        return CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url: it contains a line break (CR/LF). "
            "Remove the trailing line break and provide a 32-byte base64url-encoded key "
            "(43 unpadded or 44 padded characters)."
        )
    if has_edge_whitespace:
        return CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url: it has leading or trailing whitespace. "
            "Remove the extra whitespace and provide a 32-byte base64url-encoded key "
            "(43 unpadded or 44 padded characters)."
        )
    return CustodyConfigError(
        f"{CUSTODY_ROOT_ENV} is not valid base64/base64url. "
        "Remove any surrounding quotes, whitespace, or trailing line break, and "
        "provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
    )


def strict_custodian_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    key_id_override: str | None = None,
    require_root: bool = False,
) -> KeyCustodian:
    """Resolve and strictly validate a key custodian from env without echoing the root."""
    env = os.environ if environ is None else environ
    root_present = CUSTODY_ROOT_ENV in env
    raw_root = env.get(CUSTODY_ROOT_ENV)
    raw_key_id = key_id_override if key_id_override is not None else env.get(CUSTODY_KEY_ID_ENV)
    key_id = raw_key_id.strip() if isinstance(raw_key_id, str) else ""

    if raw_root is None or not raw_root.strip():
        if key_id:
            raise CustodyConfigError(
                f"{CUSTODY_ROOT_ENV} is missing, but {CUSTODY_KEY_ID_ENV}={key_id!r} is set. "
                f"Export {CUSTODY_ROOT_ENV} (a 32-byte base64url key) and "
                "start the tool from a new terminal after the variable is exported."
            )
        if root_present:
            suffix = (
                ", or unset it for an unwrapped raw-local store."
                if not require_root
                else "."
            )
            raise CustodyConfigError(
                f"{CUSTODY_ROOT_ENV} is missing (set to an empty value). "
                f"Export {CUSTODY_ROOT_ENV} (a 32-byte base64url key) and "
                f"start the tool from a new terminal after the variable is exported{suffix}"
            )
        if require_root:
            raise CustodyConfigError(
                f"{CUSTODY_ROOT_ENV} is missing. "
                f"Export {CUSTODY_ROOT_ENV} (a 32-byte base64url key) before deriving "
                "an anchor root fingerprint."
            )
        return RawKeyCustodian()

    if looks_like_unexpanded_env_ref(raw_root):
        raise CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} looks like an unexpanded ${{...}} variable reference "
            "instead of a base64 key; start the tool from a new terminal after the variable is exported."
        )

    if not _STRICT_BASE64_RE.fullmatch(raw_root):
        raise _invalid_base64_root_error(raw_root)

    if "=" in raw_root:
        if len(raw_root) % 4 != 0:
            raise CustodyConfigError(
                f"{CUSTODY_ROOT_ENV} is not valid base64/base64url (invalid padding). "
                "Provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
            )
        padded = raw_root
    else:
        if len(raw_root) % 4 == 1:
            raise CustodyConfigError(
                f"{CUSTODY_ROOT_ENV} is not valid base64/base64url. "
                "Provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
            )
        padded = raw_root + "=" * ((4 - len(raw_root) % 4) % 4)

    normalized = padded.replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError):
        raise CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} is not valid base64/base64url. "
            "Provide a 32-byte base64url-encoded key (43 unpadded or 44 padded characters)."
        ) from None

    if len(decoded) < 32:
        raise CustodyConfigError(
            f"{CUSTODY_ROOT_ENV} has the wrong length: it must decode to at least 32 bytes "
            "(43 unpadded or 44 padded base64url characters for a 32-byte key)."
        )

    return LocalKmsCustodian(
        root_key=decoded[:32],
        key_id=key_id or "env-root",
    )


def normalize_anchor_fingerprint(value: str | None) -> str:
    """Validate one or more comma-separated sha256:<64 hex> fingerprints without echoing input."""
    if not value or not value.strip():
        raise ValueError("anchor root fingerprint must be sha256:<64 lowercase hex>")
    if any(ord(char) < 32 or ord(char) == 127 for char in value) or any(char in "${}" for char in value):
        raise ValueError("anchor root fingerprint must be sha256:<64 lowercase hex>")
    parts = [item.strip() for item in value.split(",") if item.strip()]
    if not parts or any(not _FINGERPRINT_RE.fullmatch(item) for item in parts):
        raise ValueError("anchor root fingerprint must be sha256:<64 lowercase hex>")
    return ",".join(dict.fromkeys(parts))


def _validate_key_id_text(value: str) -> str:
    text = value.strip()
    if not text:
        raise CustodyConfigError("custody key ID must be nonempty")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise CustodyConfigError("custody key ID must not contain control characters")
    if any(char in "${}" for char in text):
        raise CustodyConfigError("custody key ID must not contain variable-expansion characters ($, {, })")
    return text


def validate_db_path(db_path: str | Path, *, require_absolute: bool = False) -> Path:
    raw = str(db_path)
    if not raw or not raw.strip() or raw == ":memory:":
        raise ValueError("database path must be a local file path, not :memory:")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("database path must not contain control characters")
    path = Path(raw)
    if require_absolute and not path.is_absolute():
        raise ValueError("--db must be an absolute local file path")
    expanded = path.expanduser()
    if expanded.is_symlink():
        raise ValueError("database path must not be a symlink")
    if expanded.exists() and not stat.S_ISREG(expanded.lstat().st_mode):
        raise ValueError("database path must be a regular file path")
    return expanded.resolve()


def validate_anchor_path(
    anchor_path: str | Path,
    resolved_db: Path,
    *,
    require_absolute: bool = False,
) -> Path:
    raw = str(anchor_path)
    if not raw or not raw.strip() or raw == ":memory:":
        raise ValueError("anchor path must be a local file path")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("anchor path must not contain control characters")
    path = Path(raw)
    if require_absolute and not path.is_absolute():
        raise ValueError(
            f"anchor path (--anchors or {ANCHOR_PATH_ENV}) must be an absolute local file path"
        )
    expanded = path.expanduser()
    if expanded.is_symlink():
        raise ValueError("anchor path must not be a symlink")
    if expanded.exists() and not stat.S_ISREG(expanded.lstat().st_mode):
        raise ValueError("anchor path must be a regular file path")
    resolved = expanded.resolve()
    if resolved == resolved_db:
        raise ValueError("anchor path must be distinct from the database path")
    return resolved


def default_anchor_path(resolved_db: Path) -> Path:
    return resolved_db.parent / DEFAULT_ANCHOR_FILENAME


def _query_sqlite_readonly(path: Path, query: str) -> list[tuple]:
    conn: sqlite3.Connection | None = None
    try:
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
            conn.execute("PRAGMA query_only=ON")
            return conn.execute(query).fetchall()
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "no such table" in msg:
                return []
            if conn is not None:
                conn.close()
                conn = None
            if "readonly" in msg or "unable to open" in msg:
                conn = sqlite3.connect(str(path), timeout=5.0)
                conn.execute("PRAGMA query_only=ON")
                try:
                    return conn.execute(query).fetchall()
                except sqlite3.OperationalError as inner:
                    if "no such table" in str(inner).lower():
                        return []
                    raise
            raise
    finally:
        if conn is not None:
            conn.close()


def read_store_chain_id(db_path: Path) -> str | None:
    """Read an existing store's chain_id without modifying or creating the database."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return None
    try:
        rows = _query_sqlite_readonly(
            db_path,
            "SELECT value FROM store_metadata WHERE key='chain_id'",
        )
    except sqlite3.DatabaseError as exc:
        raise ValueError("database path is not a valid Heartwood SQLite store") from exc
    if not rows:
        return None
    chain_id = str(rows[0][0])
    if not _CHAIN_ID_RE.fullmatch(chain_id):
        raise ValueError("store chain_id is invalid")
    return chain_id


def ensure_store_chain_id(db_path: Path) -> str:
    """Return the store's chain_id, initializing store_metadata if the store is new."""
    existing = read_store_chain_id(db_path)
    if existing is not None:
        return existing
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if not db_path.exists():
        try:
            fd = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA secure_delete=ON")
        for attempt in range(5):
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS store_metadata ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO store_metadata (key, value) VALUES ('chain_id', ?)",
            ("chain_" + secrets.token_hex(16),),
        )
        conn.commit()
        row = conn.execute(
            "SELECT value FROM store_metadata WHERE key='chain_id'"
        ).fetchone()
    except sqlite3.DatabaseError as exc:
        raise ValueError("database path is not a valid Heartwood SQLite store") from exc
    finally:
        conn.close()
    if row is None or not _CHAIN_ID_RE.fullmatch(str(row[0])):
        raise ValueError("store chain_id is invalid")
    return str(row[0])


def _store_wrapped_key_ids(db_path: Path) -> set[str]:
    if not db_path.exists() or db_path.stat().st_size == 0:
        return set()
    try:
        rows = _query_sqlite_readonly(
            db_path,
            "SELECT dek FROM keys WHERE state='active' AND dek IS NOT NULL",
        )
    except sqlite3.DatabaseError:
        return set()
    key_ids: set[str] = set()
    for (blob,) in rows:
        raw = bytes(blob)
        if not is_wrapped_key(raw):
            continue
        try:
            kid = envelope_key_id(raw)
        except (ValueError, UnicodeDecodeError, AttributeError, TypeError):
            continue
        if isinstance(kid, str) and kid:
            key_ids.add(kid)
    return key_ids


def anchor_fingerprint_for_store(
    db_path: str | Path,
    anchor_path: str | Path | None = None,
    *,
    key_id: str | None = None,
    anchor_sink_id: str | None = None,
    init_store: bool = True,
    require_absolute_db: bool = False,
    require_absolute_anchor: bool = False,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Derive the non-secret verification-root fingerprint for a store and anchor path.

    Reads HEARTWOOD_KEY_CUSTODY_ROOT_B64 from the environment without ever echoing
    or returning the custody root or any derived signing private key.
    """
    env = os.environ if environ is None else environ
    resolved_db = validate_db_path(db_path, require_absolute=require_absolute_db)
    raw_anchor: str | Path | None = anchor_path
    if raw_anchor is None:
        env_anchor = env.get(ANCHOR_PATH_ENV)
        raw_anchor = env_anchor if env_anchor and env_anchor.strip() else default_anchor_path(resolved_db)
    resolved_anchor = validate_anchor_path(
        raw_anchor,
        resolved_db,
        require_absolute=require_absolute_anchor,
    )

    if key_id is not None:
        effective_key_id = _validate_key_id_text(key_id)
    else:
        env_key_id = env.get(CUSTODY_KEY_ID_ENV)
        if env_key_id is not None and env_key_id.strip():
            effective_key_id = _validate_key_id_text(env_key_id)
        else:
            existing_kids = _store_wrapped_key_ids(resolved_db)
            if existing_kids and existing_kids != {"env-root"}:
                ids_text = ", ".join(repr(kid) for kid in sorted(existing_kids))
                hint = (
                    f" Pass --key-id {next(iter(existing_kids))!r} or set "
                    f"{CUSTODY_KEY_ID_ENV}={next(iter(existing_kids))!r}."
                    if len(existing_kids) == 1
                    else f" Pass --key-id or set {CUSTODY_KEY_ID_ENV} to match the store."
                )
                raise CustodyConfigError(
                    f"Store holds active wrapped keys under key ID(s) {ids_text}, "
                    f"so refusing to default to 'env-root'.{hint}"
                )
            effective_key_id = "env-root"

    custodian = strict_custodian_from_env(
        env,
        key_id_override=effective_key_id,
        require_root=True,
    )
    if init_store:
        chain_id = ensure_store_chain_id(resolved_db)
    else:
        chain_id = read_store_chain_id(resolved_db)
        if chain_id is None:
            raise StoreNotInitializedError(
                "store does not exist or has no chain_id yet; omit --no-init to initialize it"
            )

    sink = LocalFileAnchorSink(resolved_anchor, sink_id=anchor_sink_id)
    fingerprint = anchor_root_fingerprint(
        custodian,
        chain_id=chain_id,
        sink_id=sink.sink_id,
    )
    return {
        "ok": True,
        "db_path": str(resolved_db),
        "anchor_path": str(resolved_anchor),
        "chain_id": chain_id,
        "sink_id": sink.sink_id,
        "signing_key_id": custodian.key_id,
        "verification_root_fingerprint": fingerprint,
    }
