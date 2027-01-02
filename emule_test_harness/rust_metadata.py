"""Helpers to seed the eMuleBB Rust profile metadata store for harness scenarios.

The Rust client persists its search index and ED2K transfer manifests in a single
SQLite database (``<profileDir>/emulebb-rust-metadata.db``). Harness scenarios
that need to stage profile settings or prior client state seed that database
directly before launching the client.

To avoid duplicating the Rust schema in Python, these helpers read the canonical
``schema.sql`` and schema marker straight from the ``emulebb-metadata`` crate, so a
schema change in the client is picked up automatically. Only the small set of seed
``INSERT`` statements is coupled to specific tables.
"""

from __future__ import annotations

import re
import hashlib
import json
import os
import sqlite3
import sys
import time
import unicodedata
import uuid
from base64 import b32encode
from contextlib import closing
from pathlib import Path
from typing import Any

ED2K_PART_SIZE = 9_728_000
RUST_PROFILE_METADATA_FILE = "emulebb-rust-metadata.db"
_FULL_SETTINGS_SCHEMA = ("emulebb.metadata", 122)


# Both the offline importer and Android debug smoke use freshly initialized,
# disposable profiles. Review these reverse steps with every schema change.
UPGRADE_FIXTURE_SCHEMA = 162
UPGRADE_FIXTURE_SOURCES = (161, 160, 159, 158, 157, 156, 155, 154, 153, 152, 151, 150, 149)


def prepare_upgrade_fixture(database: sqlite3.Connection, source_schema: int) -> None:
    """Recreate one earlier schema in a fresh, inactive test profile."""
    if type(source_schema) is not int or source_schema not in UPGRADE_FIXTURE_SOURCES:
        raise ValueError("unsupported source schema in profile upgrade fixture")
    if database.in_transaction:
        raise RuntimeError("The fixture requires an idle, disposable profile")
    # Include all DDL and the two version markers in one transaction. Remove
    # the cross-column CHECK before removing the columns it references.
    with database:
        database.execute("BEGIN IMMEDIATE")
        marker = database.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall()
        if marker != [("emulebb.metadata", UPGRADE_FIXTURE_SCHEMA)]:
            found = marker[0][1] if len(marker) == 1 and type(marker[0][1]) is int else "an invalid marker"
            raise RuntimeError(
                "Refresh the upgrade fixture or align the Rust checkout. "
                f"Harness requires schema {UPGRADE_FIXTURE_SCHEMA}, found {found}."
            )
        if source_schema < 162:
            database.execute("DROP TABLE nat_port_hints")
        if source_schema < 161:
            # Drop the index before its predicate column, and the column before kad_low_id.
            database.execute("DROP INDEX download_job_sources_verified_direct_idx")
            database.execute("ALTER TABLE download_job_sources DROP COLUMN verified_direct_at_s")
        # Remove only fields absent from the selected source declaration.
        # An explicit null elsewhere and the edit revision must survive.
        for version, key in (
            (160, "$.network.publicStun"),
            (159, "$.network.rememberKadBuddies"),
            (158, "$.network.autoSeedDiscovery"),
        ):
            if source_schema < version:
                database.execute(
                    "UPDATE app_settings SET overrides_json = json_remove(overrides_json, ?1) "
                    "WHERE json_type(overrides_json, ?1) IS NOT NULL",
                    (key,),
                )
        if source_schema < 157:
            database.execute("DROP TABLE kad_buddy_candidates")
        if source_schema < 156:
            # Older daemons do not accept the two optional Kad controls.
            # Change only fixture overrides. Keep explicit nulls on other keys.
            database.execute(
                "UPDATE app_settings SET overrides_json = "
                "json_remove(overrides_json, '$.sharing.kadBuddyMaxSlots', "
                "'$.sharing.kadPublishMaxPacketsPerSecond') "
                "WHERE json_type(overrides_json, '$.sharing.kadBuddyMaxSlots') IS NOT NULL "
                "OR json_type(overrides_json, '$.sharing.kadPublishMaxPacketsPerSecond') IS NOT NULL"
            )
        if source_schema < 155:
            database.execute("DROP TABLE peer_browse_snapshot_metadata")
        if source_schema < 154:
            for column in ("source_route", "buddy_kad_port", "buddy_ip", "source_udp_port",
                           "source_tcp_port", "source_ip"):
                database.execute(f"ALTER TABLE kad_outbound_publish_schedule DROP COLUMN {column}")
        if source_schema < 153:
            database.execute("DROP INDEX download_job_sources_kad_idx")
            database.execute("DROP INDEX download_job_sources_identity_idx")
            database.execute("ALTER TABLE download_job_sources DROP COLUMN kad_low_id")
            database.execute("CREATE UNIQUE INDEX download_job_sources_identity_idx "
                             "ON download_job_sources(job_id, ip, tcp_port) WHERE low_client_id IS NULL")
        if source_schema == 149:
            database.execute("DROP TABLE profile_compatibility")
        else:
            database.execute("UPDATE profile_compatibility SET stable_schema = ?", (source_schema,))
        database.execute("UPDATE metadata_schema SET schema_version = ?", (source_schema,))


def _metadata_src_dir(rust_repo: Path) -> Path:
    return rust_repo / "crates" / "emulebb-metadata" / "src"


def _schema_sql(rust_repo: Path) -> str:
    return (_metadata_src_dir(rust_repo) / "schema.sql").read_text(encoding="utf-8")


def _schema_marker(rust_repo: Path) -> tuple[str, int]:
    text = (_metadata_src_dir(rust_repo) / "schema.rs").read_text(encoding="utf-8")
    schema_id = re.search(r'SCHEMA_ID:\s*&str\s*=\s*"([^"]+)"', text)
    schema_version = re.search(r"SCHEMA_VERSION:\s*i64\s*=\s*(\d+)", text)
    if schema_id is None or schema_version is None:
        raise RuntimeError("could not parse SCHEMA_ID/SCHEMA_VERSION from emulebb-metadata schema.rs")
    return schema_id.group(1), int(schema_version.group(1))


def require_historical_profile_schema(rust_repo: Path, expected: int) -> None:
    """Verify the schema of an explicitly selected pre-discovery-control package."""
    if (type(expected) is not int or expected not in (136, 147, 150)
            or _schema_marker(rust_repo) != ("emulebb.metadata", expected)):
        raise ValueError("The selected Rust source does not match the historical profile schema")


def _settings_column(marker: tuple[str, int]) -> str:
    return "document_json" if marker == _FULL_SETTINGS_SCHEMA else "overrides_json"


def normalize_search_text(value: str) -> str:
    """Mirror ``emulebb_metadata::text::normalize_search_text`` for FTS seed rows."""

    folded = "".join(ch.lower() for ch in unicodedata.normalize("NFKC", value))
    spaced = "".join(ch if ch.isalnum() else " " for ch in folded)
    return " ".join(spaced.split())



def create_metadata_db(rust_repo: Path, db_path: Path) -> None:
    """Create ``emulebb-rust-metadata.db`` with the canonical schema and marker row.

    The Rust ``MetadataStore`` keeps a pre-existing database only when the
    ``metadata_schema`` marker matches its compiled ``SCHEMA_ID``/``SCHEMA_VERSION``;
    otherwise startup fails and requires a fresh profile. The marker lets seed rows survive
    daemon startup.
    """

    db_path.parent.mkdir(parents=True, exist_ok=True)
    schema_id, schema_version = _schema_marker(rust_repo)
    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        # WHY: executescript commits any pending transaction first. Start it
        # here so the schema and seed rows commit together, once per profile.
        conn.executescript("BEGIN IMMEDIATE;\n" + _schema_sql(rust_repo))
        conn.execute(
            "INSERT INTO metadata_schema(schema_id, schema_version, created_at_s) VALUES (?, ?, ?)",
            (schema_id, schema_version, now),
        )
        conn.execute(
            """
            INSERT INTO profile(id, uuid, created_by, created_at_s, updated_at_s)
            VALUES (1, ?, 'emulebb-rust', ?, ?)
            """,
            (str(uuid.uuid4()), now, now),
        )
        column = _settings_column((schema_id, schema_version))
        document = _settings_json(saved_settings_defaults(rust_repo)) if column == "document_json" else "{}"
        conn.execute(f"INSERT INTO app_settings(id,revision,{column}) VALUES(1,1,?)", (document,))
        conn.commit()


def saved_settings_defaults(rust_repo: Path) -> dict[str, Any]:
    """Load the Rust-generated test snapshot, checked against compiled defaults."""
    fixture = rust_repo / "crates/emulebb-settings/tests/fixtures/default-settings.json"
    return json.loads(fixture.read_text(encoding="utf-8"))


def _settings_json(document: dict[str, Any]) -> str:
    encoded = json.dumps(document, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 131072:
        raise ValueError("Saved settings fixture exceeds the 128 KiB document budget")
    return encoded


def _setting_leaf(document: dict[str, Any], key: str) -> dict[str, Any]:
    branch = document
    for segment in key.split("."):
        if not isinstance(branch, dict) or segment not in branch:
            raise ValueError(f"Unknown canonical setting key: {key}")
        branch = branch[segment]
    if not isinstance(branch, dict) or set(branch) != {"mode", "value"}:
        raise ValueError(f"Expected a canonical setting leaf: {key}")
    return branch


def _write_override(branch: dict[str, Any], path: list[str], value: Any, *, custom: bool) -> None:
    name, *rest = path
    if rest:
        child = branch.setdefault(name, {})
        _write_override(child, rest, value, custom=custom)
        if not child:
            del branch[name]
    elif custom:
        branch[name] = value
    else:
        branch.pop(name, None)


def edit_app_settings(rust_repo: Path, db_path: Path, values: dict[str, Any], *,
                      reset: tuple[str, ...] = ()) -> int:
    """Prepare one current-schema settings edit in a stopped test profile.

    Keys are current dotted product keys. Native startup owns value validation;
    this fixture writer enforces key structure, revision and serialized size.
    """
    if not values and not reset:
        raise ValueError("Settings edit must contain a set or reset")
    if len(set(reset)) != len(reset) or set(values).intersection(reset):
        raise ValueError("Settings edit contains duplicate or overlapping resets")
    marker = _schema_marker(rust_repo)
    column = _settings_column(marker)
    full_document = marker == _FULL_SETTINGS_SCHEMA
    defaults = saved_settings_defaults(rust_repo)
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=rw", uri=True)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall() != [marker]:
                raise RuntimeError("Settings fixture requires the selected metadata schema marker")
            row = conn.execute(f"SELECT revision,{column} FROM app_settings WHERE id=1").fetchone()
            if row is None:
                raise RuntimeError("Canonical settings singleton is missing")
            revision, encoded = row
            if not 1 <= revision < 9223372036854775807:
                raise ValueError("Settings revision cannot advance")
            document = json.loads(encoded)
            for key in reset:
                default = _setting_leaf(defaults, key)["value"]
                if full_document:
                    _setting_leaf(document, key).update(mode="default", value=default)
                else:
                    _write_override(document, key.split("."), None, custom=False)
            for key, value in values.items():
                default = _setting_leaf(defaults, key)["value"]
                # JSON booleans and integers are distinct product types.
                same = type(value) is type(default) and value == default
                if full_document:
                    _setting_leaf(document, key).update(mode="default" if same else "custom", value=value)
                else:
                    _write_override(document, key.split("."), value, custom=not same)
            encoded = _settings_json(document)
            changed = conn.execute(f"UPDATE app_settings SET revision=?,{column}=? WHERE id=1 AND revision=?",
                                   (revision + 1, encoded, revision)).rowcount
            if changed != 1:
                raise RuntimeError("Settings fixture revision changed during write")
            return revision + 1


def read_app_settings(db_path: Path) -> tuple[int, dict[str, Any]]:
    """Read stored overrides or the historical complete document without repairs."""
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        markers = conn.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall()
        if len(markers) != 1:
            raise RuntimeError("Canonical metadata schema marker is missing or ambiguous")
        column = _settings_column(markers[0])
        row = conn.execute(f"SELECT revision,{column} FROM app_settings WHERE id=1").fetchone()
        if row is None:
            raise RuntimeError("Canonical settings singleton is missing")
        return row[0], json.loads(row[1])


def initialize_local_discovery(rust_repo: Path, db_path: Path) -> None:
    """Mark both discovery domains initialized after staging a local fixture.

    Deliberately empty local lists are complete too. Require an existing current
    database and both canonical rows; never create or repair fixture state.
    """
    expected_marker = _schema_marker(rust_repo)
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=rw", uri=True)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            markers = conn.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall()
            if markers != [expected_marker]:
                raise RuntimeError("local discovery requires the current metadata schema marker")
            changed = conn.execute(
                "UPDATE discovery_initialization SET status = 'initialized' "
                "WHERE domain IN ('servers', 'kad')"
            ).rowcount
            if changed != 2:
                raise RuntimeError("local discovery requires both canonical initialization rows")


def read_discovery_snapshot(rust_repo: Path, db_path: Path) -> dict[str, object]:
    """Read current-schema discovery status, counts and bootstrap endpoints."""
    expected = _schema_marker(rust_repo)
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        with conn:
            conn.execute("BEGIN")
            if conn.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall() != [expected]:
                raise RuntimeError("discovery snapshot requires the current metadata schema marker")
            states = dict(conn.execute("SELECT domain, status FROM discovery_initialization"))
            if set(states) != {"servers", "kad"} or any(status not in {"pending", "initialized"} for status in states.values()):
                raise RuntimeError("discovery snapshot requires both canonical initialization states")
            revision = conn.execute("SELECT revision FROM kad_routing_revision WHERE id=1").fetchone()
            if revision is None:
                raise RuntimeError("discovery snapshot requires the Kad routing revision singleton")
            bootstrap_endpoints = [
                endpoint for (endpoint,) in conn.execute(
                    "SELECT endpoint FROM kad_bootstrap_endpoints ORDER BY position"
                )
            ]
            return {
                "servers": {"status": states["servers"], "count": conn.execute(
                    "SELECT count(*) FROM servers WHERE deleted_at_s IS NULL").fetchone()[0]},
                "kad": {"status": states["kad"], "revision": revision[0], "contactCount": conn.execute(
                    "SELECT count(*) FROM kad_routing_contacts").fetchone()[0],
                    "bootstrapEndpointCount": len(bootstrap_endpoints),
                    "bootstrapEndpoints": bootstrap_endpoints},
            }


def require_current_profile_database(rust_repo: Path, db_path: Path) -> None:
    """Check the selected marker, profile row, required job tables, and foreign keys.

    The Rust metadata opener remains the authority for full schema semantics.
    """

    schema_id, schema_version = _schema_marker(rust_repo)
    try:
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            marker = conn.execute("SELECT schema_id, schema_version FROM metadata_schema").fetchall()
            if marker != [(schema_id, schema_version)]:
                raise RuntimeError(
                    f"metadata schema marker must be {schema_id}@{schema_version}, got {marker!r}"
                )
            profile_count = conn.execute(
                "SELECT count(*) FROM profile WHERE id = 1"
            ).fetchone()[0]
            if profile_count != 1:
                raise RuntimeError("metadata profile singleton row is missing")
            for table in (
                "known_files", "download_content_verifications", "download_jobs", "download_job_pieces",
                "download_job_md4_part_hashes", "download_job_aich_part_hashes",
                "download_job_verified_ranges", "download_job_sources",
            ):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
            if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise RuntimeError("metadata profile contains broken foreign-key references")
    except sqlite3.DatabaseError as exc:
        raise RuntimeError(f"invalid current Rust profile database {db_path}: {exc}") from exc


def replace_kad_bootstrap_endpoints(db_path: Path, endpoints: list[str]) -> None:
    """Replace the ordered Rust Kad bootstrap endpoint list."""

    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("DELETE FROM kad_bootstrap_endpoints")
        for position, endpoint in enumerate(endpoints):
            if not endpoint.strip():
                raise ValueError("Kad bootstrap endpoint must not be empty")
            conn.execute(
                """
                INSERT INTO kad_bootstrap_endpoints(position, endpoint, updated_at_s)
                VALUES (?, ?, ?)
                """,
                (position, endpoint, now),
            )
        conn.commit()


def seed_local_user_hash(db_path: Path, user_hash: bytes) -> None:
    """Seed the Rust ED2K user-hash identity from stock ``preferences.dat`` bytes."""

    if len(user_hash) != 16:
        raise ValueError("ED2K user hash must be exactly 16 bytes")
    normalized = bytearray(user_hash)
    normalized[5] = 0x0E
    normalized[14] = 0x6F
    if _user_hash_is_bad(bytes(normalized)):
        raise ValueError("ED2K user hash must not be an eMule bad hash")
    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO local_identities(
                identity_kind, public_identity, private_secret, created_at_s, updated_at_s
            )
            VALUES ('ed2k-user-hash', ?, NULL, ?, ?)
            ON CONFLICT(identity_kind) DO UPDATE SET
                public_identity = excluded.public_identity,
                private_secret = NULL,
                updated_at_s = excluded.updated_at_s
            """,
            (bytes(normalized), now, now),
        )
        conn.commit()


def _user_hash_is_bad(user_hash: bytes) -> bool:
    lo = int.from_bytes(user_hash[:8], "little")
    hi = int.from_bytes(user_hash[8:], "little")
    return (lo & 0xFFFF_00FF_FFFF_FFFF) == 0 and (hi & 0xFF00_FFFF_FFFF_FFFF) == 0


def seed_server(db_path: Path, server: dict[str, object]) -> None:
    """Seed one enabled ED2K server row into the Rust SQLite profile."""

    address = str(server.get("host") or server.get("address") or "").strip()
    port = int(server.get("port") or 0)
    if not address or not (1 <= port <= 65535):
        raise ValueError("Rust server seed requires host/address and port.")
    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        _initialize_server_discovery(conn)
        conn.execute(
            """
            INSERT INTO servers(
                address, port, name, description, server_priority, static_server,
                enabled, failed_count, ping_ms, users, files, soft_files, hard_files,
                version, obfuscation_tcp_port, udp_flags, first_seen_at_s, last_seen_at_s, deleted_at_s
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, 0, 0, 0, 0, ?, ?, ?, ?, ?, NULL)
            ON CONFLICT(address, port) WHERE deleted_at_s IS NULL DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                server_priority = excluded.server_priority,
                static_server = excluded.static_server,
                enabled = excluded.enabled,
                version = excluded.version,
                obfuscation_tcp_port = excluded.obfuscation_tcp_port,
                udp_flags = excluded.udp_flags,
                last_seen_at_s = excluded.last_seen_at_s
            """,
            (
                address,
                port,
                str(server.get("name") or ""),
                str(server.get("description") or ""),
                str(server.get("serverPriority") or "normal"),
                1 if bool(server.get("staticServer", True)) else 0,
                1 if bool(server.get("enabled", True)) else 0,
                str(server.get("version") or ""),
                _optional_int(server.get("obfuscationPortTcp") or server.get("obfuscationTcpPort")),
                _optional_int(server.get("udpFlags")),
                now,
                now,
            ),
        )
        conn.commit()


def clear_servers(db_path: Path) -> None:
    """Deliberately empty the server list and prevent first-run repopulation."""

    with closing(sqlite3.connect(db_path)) as conn:
        _initialize_server_discovery(conn)
        conn.execute("DELETE FROM servers")
        conn.commit()


def _initialize_server_discovery(conn: sqlite3.Connection) -> None:
    """Claim fixture-owned server state in the caller's mutation transaction."""
    changed = conn.execute(
        "UPDATE discovery_initialization SET status = 'initialized' WHERE domain = 'servers'"
    ).rowcount
    if changed != 1:
        raise RuntimeError("server fixture requires its canonical initialization row")


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    return int(value)


def seed_indexed_file(
    db_path: Path,
    *,
    ed2k_hash: str,
    name: str,
    size_bytes: int,
    content_type: str = "archive",
    availability_score: int = 0,
    origin: str,
) -> None:
    """Seed a harvested search-index entry (mirrors ``MetadataStore::upsert_indexed_file``)."""

    if origin not in {"local_share", "transfer", "passive_cache"}:
        raise ValueError("Indexed file origin is invalid.")
    hash_blob = bytes.fromhex(ed2k_hash)
    normalized = normalize_search_text(name)
    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(
            """
            INSERT INTO known_files(
                ed2k_hash, size_bytes, display_name,
                content_type, availability_score, first_seen_at_s, last_seen_at_s, updated_at_s
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ed2k_hash) DO UPDATE SET
                size_bytes = excluded.size_bytes,
                display_name = excluded.display_name,
                content_type = excluded.content_type,
                availability_score = max(known_files.availability_score, excluded.availability_score),
                last_seen_at_s = excluded.last_seen_at_s,
                updated_at_s = excluded.updated_at_s
            """,
            (hash_blob, size_bytes, name, content_type, availability_score, now, now, now),
        )
        known_file_id = conn.execute(
            "SELECT id FROM known_files WHERE ed2k_hash = ?", (hash_blob,)
        ).fetchone()[0]
        conn.execute(
            """
            INSERT INTO known_file_origins(
                known_file_id, origin, size_bytes, content_type,
                availability_score, first_seen_at_s, last_seen_at_s
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(known_file_id, origin) DO UPDATE SET
                size_bytes = excluded.size_bytes,
                content_type = excluded.content_type,
                availability_score = max(
                    known_file_origins.availability_score,
                    excluded.availability_score
                ),
                last_seen_at_s = excluded.last_seen_at_s
            """,
            (
                known_file_id,
                origin,
                size_bytes,
                content_type,
                availability_score,
                now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO file_names(known_file_id, name, normalized_name, seen_count, first_seen_at_s, last_seen_at_s)
            VALUES (?, ?, ?, 1, ?, ?)
            ON CONFLICT(known_file_id, normalized_name) DO UPDATE SET
                name = excluded.name,
                seen_count = file_names.seen_count + 1,
                last_seen_at_s = excluded.last_seen_at_s
            """,
            (known_file_id, name, normalized, now, now),
        )
        file_name_id = conn.execute(
            "SELECT id FROM file_names WHERE known_file_id = ? AND normalized_name = ?",
            (known_file_id, normalized),
        ).fetchone()[0]
        conn.execute(
            """
            INSERT INTO file_name_origins(
                file_name_id, origin, first_seen_at_s, last_seen_at_s
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(file_name_id, origin) DO UPDATE SET
                last_seen_at_s = excluded.last_seen_at_s
            """,
            (file_name_id, origin, now, now),
        )
        conn.commit()


def seed_download_job(
    db_path: Path,
    *,
    ed2k_hash: str,
    name: str,
    size_bytes: int,
    piece_size: int,
    completed: bool = False,
    md4_hashset_acquired: bool = False,
    md4_hashset: list[str] | None = None,
    aich_hashset_acquired: bool = False,
    aich_root: str | None = None,
    aich_root_origin: str | None = None,
    aich_hashset: list[str] | None = None,
    sources: list[dict] | None = None,
    upload_priority: str = "normal",
    all_time_uploaded_bytes: int = 0,
    all_time_upload_requests: int = 0,
    all_time_upload_accepts: int = 0,
    last_upload_requested_at_s: int | None = None,
    comment: str = "",
    rating: int = 0,
) -> str:
    """Seed one fresh, ID-keyed download job without granting filesystem authority.

    A supplied AICH root is an operator-link claim. The known file owns accepted
    content identity. Completed fixture pieces have no delivered path or job
    finalization claim.
    """
    hash_blob = bytes.fromhex(ed2k_hash)
    if len(hash_blob) != 16 or size_bytes <= 0 or piece_size <= 0:
        raise ValueError("fixture requires a 16-byte hash and positive size and piece size")
    if (aich_root is None) != (aich_root_origin is None) or aich_root_origin not in (None, "operator_link"):
        raise ValueError("a supplied fixture AICH root requires explicit operator_link origin")
    root_blob = bytes.fromhex(aich_root) if aich_root is not None else None
    if root_blob is not None and len(root_blob) != 20:
        raise ValueError("fixture AICH root must contain 20 bytes")
    md4_hashset = md4_hashset or []
    aich_hashset = aich_hashset or []
    sources = sources or []
    piece_count = (size_bytes + piece_size - 1) // piece_size
    now_s = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT id, size_bytes, aich_root, aich_root_origin FROM known_files WHERE ed2k_hash = ?",
            (hash_blob,),
        ).fetchone()
        if existing is not None:
            active = conn.execute(
                """SELECT 1 FROM download_jobs WHERE known_file_id = ?
                   AND removed_at_s IS NULL AND finalized_at_s IS NULL""",
                (existing[0],),
            ).fetchone()
            if active is not None:
                raise ValueError("cannot reseed established download job")
            if existing[1] is not None and existing[1] != size_bytes:
                raise ValueError("fixture conflicts with accepted file size")
            if existing[2] is not None:
                if root_blob is not None and root_blob != existing[2]:
                    raise ValueError("fixture conflicts with accepted AICH root")
                root_blob, aich_root_origin = existing[2], existing[3]
        if aich_hashset_acquired and root_blob is None:
            raise ValueError("acquired AICH part hashes require an accepted root")
        if existing is None:
            conn.execute(
                """INSERT INTO known_files(
                   ed2k_hash, display_name,
                   all_time_uploaded_bytes, all_time_upload_requests, all_time_upload_accepts,
                   last_upload_requested_at_s, first_seen_at_s, last_seen_at_s, updated_at_s,
                   upload_priority, comment, rating)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (hash_blob, name, all_time_uploaded_bytes,
                 all_time_upload_requests, all_time_upload_accepts, last_upload_requested_at_s,
                 now_s, now_s, now_s, upload_priority, comment, rating),
            )
        known_file_id = conn.execute(
            "SELECT id FROM known_files WHERE ed2k_hash = ?", (hash_blob,)
        ).fetchone()[0]
        job_id = conn.execute(
            """INSERT INTO download_jobs(
               known_file_id, expected_size_bytes, display_name, part_size_bytes, part_count,
               payload_complete,
               md4_hashset_acquired, aich_hashset_acquired, aich_root, aich_root_origin,
               aich_trust_generation, delivery_state, created_at_s,
               updated_at_s, payload_verified_at_s)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)""",
            (known_file_id, size_bytes, name, piece_size, piece_count, int(completed), int(md4_hashset_acquired),
             int(aich_hashset_acquired), root_blob, aich_root_origin,
             1 if root_blob is not None else 0,
             now_s, now_s, now_s if completed else None),
        ).lastrowid
        conn.execute(
            "UPDATE known_files SET latest_download_job_id = ? WHERE id = ?", (job_id, known_file_id)
        )
        for piece_index in range(piece_count):
            present_bytes = expected_piece_length(size_bytes, piece_size, piece_index) if completed else 0
            conn.execute(
                """INSERT INTO download_job_pieces(job_id, piece_index, state, prefix_bytes, present_bytes, updated_at_s)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (job_id, piece_index, "Verified" if completed else "Missing",
                 present_bytes, present_bytes, now_s),
            )
        for index, part_hash in enumerate(md4_hashset):
            conn.execute(
                "INSERT INTO download_job_md4_part_hashes(job_id, part_index, md4_hash) VALUES (?, ?, ?)",
                (job_id, index, bytes.fromhex(part_hash)),
            )
        for index, part_hash in enumerate(aich_hashset):
            conn.execute(
                "INSERT INTO download_job_aich_part_hashes(job_id, part_index, aich_hash) VALUES (?, ?, ?)",
                (job_id, index, bytes.fromhex(part_hash)),
            )
        for source in sources:
            user_hash = source.get("user_hash")
            conn.execute(
                """INSERT INTO download_job_sources(
                   job_id, ip, tcp_port, user_hash, first_seen_at_s, last_seen_at_s)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (job_id, source["ip"], source["tcp_port"],
                 bytes.fromhex(user_hash) if user_hash else None, now_s, now_s),
            )
        if completed:
            conn.execute(
                """INSERT INTO download_job_verified_ranges(job_id, start_offset, end_offset, created_at_s)
                   VALUES (?, 0, ?, ?)""",
                (job_id, size_bytes, now_s),
            )
        conn.commit()
        return str(job_id)


def seed_retained_download_scale(
    db_path: Path, *, count: int = 100_000, unfinished_count: int | None = None,
) -> dict[str, int]:
    """Seed a stopped profile with retained history and sparse unfinished work.

    This metadata-only fixture grants no deletion authority and creates no
    output files. It qualifies retained-job browsing, not payload verification
    or a physical shared library. One transaction and a streaming loop keep
    fixture construction independent of per-job connection overhead.
    """
    if type(count) is not int or count <= 0:
        raise ValueError("retained download count must be a positive integer")
    if unfinished_count is not None and (type(unfinished_count) is not int or not 0 <= unfinished_count <= count):
        raise ValueError("unfinished download count must fit the retained cohort")
    now_s = int(time.time())
    result = {"jobs": count, "completed": 0, "stopped": 0, "queued": 0}
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM download_jobs LIMIT 1").fetchone():
            raise ValueError("retained scale fixture requires an empty download collection")
        for index in range(1, count + 1):
            hash_blob = index.to_bytes(16, "big")
            name = f"retained-{index:09d}.bin"
            bucket = index % 1000
            state = "queued" if bucket == 0 else "stopped" if bucket < 10 else "completed"
            if unfinished_count is not None:
                # Small resource profiles use a separate active transfer.
                state = "stopped" if index <= unfinished_count else "completed"
            complete = state == "completed"
            result[state] += 1
            known_id = conn.execute(
                """INSERT INTO known_files(ed2k_hash,display_name,size_bytes,
                   first_seen_at_s,last_seen_at_s,updated_at_s) VALUES(?,?,1024,?,?,?)""",
                (hash_blob, name, now_s, now_s, now_s),
            ).lastrowid
            path_id = None
            if complete:
                path_id = _upsert_local_path(
                    conn, str(db_path.parent / "absent-scale-outputs" / name), now_s
                )
                conn.execute(
                    """INSERT INTO download_content_verifications(known_file_id,display_name,
                       first_verified_at_s,last_verified_at_s) VALUES(?,?,?,?)""",
                    (known_id, name, now_s, now_s),
                )
            job_id = conn.execute(
                """INSERT INTO download_jobs(known_file_id,expected_size_bytes,display_name,
                   part_size_bytes,part_count,payload_complete,intent,delivery_state,
                   delivery_ownership,delivered_path_id,finalized_at_s,
                   internal_storage_retired,created_at_s,updated_at_s,payload_verified_at_s)
                   VALUES(?,1024,?,9728000,1,?,?,?,?,?,?,?,?,?,?)""",
                (known_id, name, int(complete),
                 "stopped" if state == "stopped" else "started",
                 "delivered" if complete else "pending", "unowned" if complete else "none",
                 path_id, now_s if complete else None, int(complete), now_s, now_s,
                 now_s if complete else None),
            ).lastrowid
            conn.execute("UPDATE known_files SET latest_download_job_id=? WHERE id=?", (job_id, known_id))
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("retained scale fixture violates metadata references")
        conn.commit()
    return result


def seed_legacy_peer_ratings(db_path: Path) -> str:
    """Exercise raw OP_FILEDESC bytes saved by earlier clients on one stopped scale job."""
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=rw", uri=True)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        job = conn.execute(
            """SELECT j.id FROM download_jobs j JOIN known_files k ON k.id=j.known_file_id
               WHERE j.display_name='retained-000000001.bin' AND j.intent='stopped'
                 AND k.ed2k_hash=? AND NOT EXISTS(SELECT 1 FROM download_job_sources WHERE job_id=j.id)""",
            ((1).to_bytes(16, "big"),),
        ).fetchone()
        if job is None:
            raise ValueError("expected a fresh stopped scale job without sources")
        now = int(time.time())
        rows = [(0, "zero"), (1, "low"), (6, ""), (5, "high"), (6, "six"), (255, "last")]
        conn.executemany(
            """INSERT INTO download_job_sources(
               job_id,ip,tcp_port,file_rating,file_comment,first_seen_at_s,last_seen_at_s)
               VALUES(?,?,4662,?,?,?,?)""",
            ((job[0], f"192.0.2.{index}", rating, note, now, now)
             for index, (rating, note) in enumerate(rows, 1)),
        )
        conn.commit()
        return str(job[0])


def seed_shared_directory_roots(db_path: Path, roots: list[dict[str, Any]]) -> None:
    """Seed Rust shared-directory roots before daemon startup.

    The daemon validates files and admits memberships during its root scan.
    This helper seeds configuration only; it grants no file serving authority.
    """

    now = int(time.time())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        # WHY: root IDs identify a resource lifetime. Replacing a fixture retires
        # its previous roots; reusing the same path must allocate a fresh ID.
        conn.execute(
            "DELETE FROM shared_directory_root_origins WHERE root_id IN "
            "(SELECT id FROM shared_directory_roots WHERE deleted_at_s IS NULL)"
        )
        conn.execute(
            "UPDATE shared_directory_roots SET monitor_owned=0, shareable=0, "
            "accessible=0, enabled=0, deleted_at_s=? WHERE deleted_at_s IS NULL",
            (now,),
        )
        for root in roots:
            path = str(root.get("path") or "")
            if not path.strip("\\"):
                continue
            path_id = _upsert_local_path(conn, path, now)
            conn.execute(
                """
                INSERT INTO shared_directory_roots(
                    path_id, monitor_owned, shareable, accessible,
                    enabled, created_at_s, deleted_at_s
                )
                VALUES (?, ?, ?, ?, 1, ?, NULL)
                """,
                (
                    path_id,
                    1 if root.get("monitorOwned") else 0,
                    1 if root.get("shareable", True) else 0,
                    1 if root.get("accessible", True) else 0,
                    now,
                ),
            )
        # Startup rebuilds the active configuration from origins. A root without
        # an origin disappears before its first scan.
        conn.execute(
            "INSERT INTO shared_directory_root_origins(root_id,origin,monitor_owned,shareable,accessible) "
            "SELECT id,'explicit',monitor_owned,shareable,accessible FROM shared_directory_roots "
            "WHERE deleted_at_s IS NULL"
        )
        conn.commit()


def expected_piece_length(file_size: int, piece_size: int, piece_index: int) -> int:
    start = piece_index * piece_size
    return max(0, min(start + piece_size, file_size) - start)


def read_download_job_manifest(db_path: Path, job_id: str) -> dict | None:
    """Read the captured job's persisted protocol manifest and identity facts."""
    if (not isinstance(job_id, str) or not job_id.isascii() or not job_id.isdecimal()
            or len(job_id) > 19
            or str(int(job_id)) != job_id or not 0 < int(job_id) <= 9223372036854775807):
        raise ValueError("job ID must be a positive canonical decimal i64 string")
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        # A single snapshot keeps retirement of child rows from mixing with
        # an earlier job/header read during live two-client diagnostics.
        conn.execute("BEGIN")
        row = conn.execute(
            """SELECT jobs.id, lower(hex(known.ed2k_hash)), jobs.display_name,
                      jobs.expected_size_bytes, jobs.part_size_bytes, jobs.payload_complete,
                      jobs.md4_hashset_acquired, jobs.aich_hashset_acquired,
                      CASE WHEN jobs.aich_root IS NULL THEN NULL ELSE lower(hex(jobs.aich_root)) END,
                      jobs.aich_root_origin, jobs.aich_trust_generation,
                      known.upload_priority, known.comment, known.rating, known.upload_priority = 'auto',
                      known.all_time_uploaded_bytes, known.all_time_upload_requests,
                      known.all_time_upload_accepts, known.last_upload_requested_at_s,
                      jobs.execution_generation, jobs.selected_temp_path_id, jobs.storage_path_id,
                      jobs.storage_directory_marker_id, jobs.finalized_at_s,
                      jobs.internal_storage_retired, jobs.intent,
                      jobs.known_file_id
               FROM download_jobs AS jobs
               JOIN known_files AS known ON known.id = jobs.known_file_id
               WHERE jobs.id = ?""",
            (int(job_id),),
        ).fetchone()
        if row is None:
            return None
        sources = [
            {"ip": src[0], "tcp_port": src[1], "user_hash": src[2]}
            for src in conn.execute(
                """SELECT ip, tcp_port,
                          CASE WHEN user_hash IS NULL THEN NULL ELSE lower(hex(user_hash)) END
                   FROM download_job_sources WHERE job_id = ? ORDER BY id""",
                (int(job_id),),
            )
        ]
        md4_hashset = [
            part[0] for part in conn.execute(
                "SELECT lower(hex(md4_hash)) FROM download_job_md4_part_hashes WHERE job_id = ? ORDER BY part_index",
                (int(job_id),),
            )
        ]
        aich_hashset = [
            part[0] for part in conn.execute(
                "SELECT lower(hex(aich_hash)) FROM download_job_aich_part_hashes WHERE job_id = ? ORDER BY part_index",
                (int(job_id),),
            )
        ]
        history = conn.execute(
            """SELECT known.size_bytes,
                      CASE WHEN verification.aich_root_verified = 1 THEN lower(hex(known.aich_root)) END,
                      verification.first_verified_at_s, verification.last_verified_at_s
               FROM download_content_verifications AS verification
               JOIN known_files AS known ON known.id = verification.known_file_id
               WHERE verification.known_file_id = ?""",
            (row[26],),
        ).fetchone()
        verified = conn.execute(
            """SELECT content.display_name, content.part_size_bytes, content.part_count,
                      CASE WHEN content.aich_root_verified = 1 THEN lower(hex(known.aich_root)) END,
                      content.known_file_id
               FROM verified_local_content AS content
               JOIN known_files AS known ON known.id = content.known_file_id
               WHERE content.known_file_id = ?""",
            (row[26],),
        ).fetchone()
        verified_md4 = [part[0] for part in conn.execute(
            """SELECT lower(hex(parts.md4_hash)) FROM verified_local_md4_hashes AS parts
               JOIN download_jobs AS jobs ON jobs.known_file_id = parts.known_file_id
               WHERE jobs.id = ? ORDER BY parts.part_index""", (int(job_id),)
        )]
        verified_aich = [part[0] for part in conn.execute(
            """SELECT lower(hex(parts.aich_hash)) FROM verified_local_aich_hashes AS parts
               JOIN download_jobs AS jobs ON jobs.known_file_id = parts.known_file_id
               WHERE jobs.id = ? ORDER BY parts.part_index""", (int(job_id),)
        )]
    return {
        "job_id": str(row[0]), "file_hash": row[1], "canonical_name": row[2],
        "file_size": row[3], "piece_size": row[4], "completed": bool(row[5]),
        "md4_hashset_acquired": bool(row[6]), "aich_hashset_acquired": bool(row[7]),
        "aich_root": row[8], "aich_root_origin": row[9], "aich_trust_generation": row[10],
        "upload_priority": row[11], "comment": row[12], "rating": row[13],
        "auto_upload_priority": bool(row[14]), "all_time_uploaded_bytes": row[15],
        "all_time_upload_requests": row[16], "all_time_upload_accepts": row[17],
        "last_upload_requested_at_s": row[18], "execution_generation": row[19],
        "selected_temp_path_id": row[20], "storage_path_id": row[21],
        "storage_directory_marker_id": row[22], "terminal_completed_at_s": row[23],
        "internal_storage_retired": bool(row[24]), "intent": row[25],
        "known_file_id": row[26],
        "md4_hashset": md4_hashset, "aich_hashset": aich_hashset, "sources": sources,
        "completion_history": None if history is None else {
            "size_bytes": history[0], "aich_root": history[1],
            "first_completed_at_s": history[2], "last_completed_at_s": history[3],
        },
        "verified_local_content": None if verified is None else {
            "display_name": verified[0], "part_size_bytes": verified[1],
            "part_count": verified[2], "aich_root": verified[3],
            "known_file_id": verified[4],
            "md4_hashset": verified_md4, "aich_hashset": verified_aich,
        },
    }


def _upsert_local_path(conn: sqlite3.Connection, display_path: str, now: int) -> int:
    del now
    native_path = _native_path_storage_bytes(display_path)
    search_key = normalize_path_key(display_path)
    platform = current_platform()
    conn.execute(
        """
        INSERT INTO local_paths(
            display_path, native_path, search_key, platform, sort_key, file_name_search_key
        )
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(platform, native_path) DO UPDATE SET
            display_path = excluded.display_path,
            search_key = excluded.search_key,
            sort_key = excluded.sort_key,
            file_name_search_key = excluded.file_name_search_key
        """,
        (display_path, native_path, search_key, platform, display_path.lower(), Path(display_path).name.lower()),
    )
    return conn.execute(
        "SELECT id FROM local_paths WHERE platform = ? AND native_path = ?",
        (platform, native_path),
    ).fetchone()[0]


def _native_path_storage_bytes(display_path: str) -> bytes:
    if current_platform() == "windows":
        return display_path.encode("utf-16-le", errors="surrogatepass")
    return os.fsencode(display_path)


def normalize_path_key(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    if current_platform() == "windows":
        return "".join(ch.lower() for ch in normalized)
    return normalized


def current_platform() -> str:
    if sys.platform == "darwin":
        return "macos"
    if sys.platform == "win32":
        return "windows"
    return "unix"


def seed_search_observation_fixture(rust_repo: Path, db_path: Path) -> dict[str, object]:
    """Stage frozen session provenance for native page/serialization conformance.

    The first observation has three global occurrences but only one in the
    selected session, so the HTTP proof detects accidental global accounting.
    """
    aich_root = bytes(range(20))
    size = 2**53 + 1
    media_title = "Sample Title"
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=rw", uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT schema_id,schema_version FROM metadata_schema").fetchall() != [_schema_marker(rust_repo)]:
                raise RuntimeError("search fixture requires the current metadata schema marker")
            session = connection.execute(
                "INSERT INTO search_sessions(query,normalized_query,requested_method,resolved_method,status,created_at_s,updated_at_s,completed_at_s) "
                "VALUES('Sample provenance','sample provenance','server','server','completed',1,30,30) RETURNING id"
            ).fetchone()[0]
            claim = connection.execute(
                "INSERT INTO content_claims(ed2k_hash,size_bytes,first_seen_at_s,last_seen_at_s) VALUES(?,?,10,30) RETURNING id",
                (bytes.fromhex("ab" * 16), size.to_bytes(8, "big")),
            ).fetchone()[0]
            connection.execute(
                "INSERT INTO search_results(session_id,claim_id,size_sort_key,ed2k_hash,name,ed2k_source_count,ed2k_complete_source_count,file_type,media_artist,media_album,media_title,"
                "media_length_seconds,media_bitrate_kbps,media_codec,rating,complete,directory,aich_root) "
                "SELECT ?,id,size_sort_key,ed2k_hash,'Beta.bin',9,4,'Pro','','',?,0,0,'',NULL,0,'',? FROM content_claims WHERE id=?",
                (session, media_title, aich_root, claim),
            )
            observations = []
            for metadata, first, last, count in [
                ({"name": "Alpha.bin", "source_count": 7}, 10, 20, 3),
                ({"name": "Beta.bin", "source_count": 9, "complete_source_count": 4,
                  "file_type": "pRo", "media_title": media_title, "media_length_seconds": 0,
                  "aich_root": list(aich_root)}, 30, 30, 1),
            ]:
                name = metadata["name"]
                sources = metadata["source_count"]
                complete = metadata.get("complete_source_count")
                root = metadata.get("aich_root")
                raw = json.dumps(["server", "192.0.2.10:4661", metadata],
                                 separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                observation = connection.execute(
                    "INSERT INTO content_claim_observations(claim_id,fingerprint,origin,reporter_endpoint,name,source_count,"
                    "complete_source_count,file_type,media_title,media_length_seconds,aich_root,first_seen_at_s,"
                    "last_seen_at_s,observation_count) VALUES(?,?,'server','192.0.2.10:4661',?,?,?,?,?,?,?,?,?,?) RETURNING id",
                    (claim, hashlib.sha256(raw).digest(), name, sources, complete, metadata.get("file_type"),
                     metadata.get("media_title"), metadata.get("media_length_seconds"),
                     bytes(root) if root is not None else None, first, last, count),
                ).fetchone()[0]
                observations.append(str(observation))
                connection.execute(
                    "INSERT INTO search_result_observations(session_id,claim_id,observation_id,first_seen_at_s,last_seen_at_s,observation_count) "
                    "VALUES(?,?,?,?,?,1)", (session, claim, observation, last, last),
                )
                if complete is not None:
                    connection.execute(
                        "INSERT INTO search_result_source_evidence(session_id,claim_id,observation_id) VALUES(?,?,?)",
                        (session, claim, observation),
                    )
                connection.execute(
                    "INSERT INTO search_name_reporters(session_id,claim_id,normalized_name,reporter_endpoint,unknown_origin,"
                    "quality_useful,quality_sources,quality_complete_sources,quality_rating) VALUES(?,?,?,'192.0.2.10:4661','',1,?,?,0)",
                    (session, claim, name, sources, complete or 0),
                )
                connection.execute(
                    "INSERT INTO search_name_totals(session_id,claim_id,normalized_name,vote_count,quality_useful,quality_sources,"
                    "quality_complete_sources,quality_rating) VALUES(?,?,?,1,1,?,?,0)", (session, claim, name, sources, complete or 0),
                )
            connection.execute(
                "INSERT INTO search_ed2k_reporter_maxima(session_id,claim_id,reporter_endpoint,unknown_origin,source_count,complete_source_count) "
                "VALUES(?,?,'192.0.2.10:4661','',9,4)",(session,claim),
            )
            connection.executemany(
                "INSERT INTO search_field_quality(session_id,claim_id,field,quality_useful,quality_sources,quality_complete_sources,quality_rating) "
                "VALUES(?,?,?,1,9,4,0)", ((session, claim, field) for field in ("file_type", "media_title", "aich_root")),
            )
    return {"sessionId": str(session), "resultId": str(claim), "observationIds": observations,
            "reportedAichHash": b32encode(aich_root).decode("ascii"), "sizeBytes": str(size)}
