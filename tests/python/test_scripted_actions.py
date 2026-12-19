"""Unit tests for the scripted-action capture core (no live client)."""

from __future__ import annotations

import ctypes
import hashlib
import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

from emule_test_harness import scripted_actions as sa

pytestmark = pytest.mark.unit


@pytest.mark.skipif(sys.platform != "linux", reason="OpenSSL 3 native MD4 path is Linux-only")
def test_linux_md4_uses_an_isolated_legacy_provider() -> None:
    def default_md4() -> bytes | None:
        try:
            return hashlib.new("md4", b"abc").digest()
        except ValueError:
            return None

    before = default_md4()
    sha256 = hashlib.new("sha256", b"abc").digest()
    result = sa._linux_md4_digest(b"abc")
    if result is None:
        pytest.skip("System OpenSSL 3 legacy provider is unavailable")
    assert result.hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert sa._linux_md4_digest(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    for size in (55, 56, 63, 64, 65, 257):
        payload = (bytes(range(256)) * 2)[:size]
        assert sa._linux_md4_digest(payload) == sa._portable_md4_digest(payload)
    assert default_md4() == before
    assert hashlib.new("sha256", b"abc").digest() == sha256


@pytest.mark.skipif(sys.platform != "linux", reason="OpenSSL 3 native MD4 path is Linux-only")
def test_linux_md4_uses_python_fallback_when_openssl_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable_hash(_name):
        raise ValueError("digest unavailable")

    def unavailable_library(name):
        assert name == "libcrypto.so.3"
        raise OSError("library unavailable")

    monkeypatch.setattr(hashlib, "new", unavailable_hash)
    monkeypatch.setattr(ctypes, "CDLL", unavailable_library)
    assert sa._md4_digest(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


@pytest.mark.parametrize(
    ("length", "ed2k"),
    [
        (0, "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (63, "54ba4472fcd03e99cf28f90eed9f2ae0"),
        (64, "7fc0bcb39b4dd83d7f3c8285c25e58df"),
        (65, "18cd756704ba0d7b96ce1de99d40c7f4"),
        (129, "85a0442c78a7b4eb58c61cd1947d5646"),
    ],
)
def test_file_digests_preserve_ed2k_part_boundaries(tmp_path, monkeypatch, length, ed2k) -> None:
    monkeypatch.setattr(sa, "ED2K_PART_SIZE", 64)
    payload = bytes(range(length))
    path = tmp_path / "digest-fixture"
    path.write_bytes(payload)
    assert sa.file_digests(path) == (length, ed2k, hashlib.sha256(payload).hexdigest())


def test_build_ed2k_link_roundtrip() -> None:
    link = sa.build_ed2k_link({"hash": "A" * 32, "name": "sample.bin", "size": 1234})
    assert link == "ed2k://|file|sample.bin|1234|" + "a" * 32 + "|/"


@pytest.mark.parametrize(
    ("name", "encoded_name"),
    [
        ("fixture with spaces (2026).rar", "fixture%20with%20spaces%20%282026%29.rar"),
        ("Café fixture.rar", "Caf%C3%A9%20fixture.rar"),
    ],
)
def test_build_ed2k_link_percent_encodes_file_name(name: str, encoded_name: str) -> None:
    link = sa.build_ed2k_link({"hash": "A" * 32, "name": name, "size": 1234})

    assert link == f"ed2k://|file|{encoded_name}|1234|{'a' * 32}|/"


@pytest.mark.parametrize(
    "fixture",
    [
        {"hash": "A" * 31, "name": "x", "size": 1},  # short hash
        {"hash": "A" * 32, "name": "", "size": 1},  # empty name
        {"hash": "A" * 32, "name": "x", "size": 0},  # non-positive size
    ],
)
def test_build_ed2k_link_rejects_bad_fixture(fixture: dict) -> None:
    with pytest.raises(ValueError):
        sa.build_ed2k_link(fixture)


def test_run_download_adds_absent_transfer(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, object]] = []
    fixture = {"hash": "a" * 32, "name": "sample.bin", "size": 1234}
    monkeypatch.setattr(sa, "_http_optional", lambda *_args: None)
    monkeypatch.setattr(
        sa,
        "_http",
        lambda _base, _key, path, method="GET", body=None: calls.append(
            (path, method, body)
        ),
    )

    result = sa.run_download("http://127.0.0.1:4711", "secret", fixture)

    assert result == {"added": True, "reused": False, "resumed": False}
    assert calls == [
        (
            "/api/v1/transfers",
            "POST",
            {"link": f"ed2k://|file|sample.bin|1234|{'a' * 32}|/"},
        )
    ]


def test_run_download_rejects_completed_shared_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = {"hash": "a" * 32, "name": "sample.bin", "size": 1234}

    def optional(_base: str, _key: str, path: str) -> dict | None:
        if "/transfers/" in path:
            return None
        return {
            "data": {
                "hash": "A" * 32,
                "sizeBytes": 1234,
            }
        }

    monkeypatch.setattr(sa, "_http_optional", optional)
    monkeypatch.setattr(
        sa,
        "_action_http",
        lambda *_args, **_kwargs: pytest.fail("completed fixture must not be re-added"),
    )

    with pytest.raises(sa.ActionStateError, match="already completed") as captured:
        sa.run_download("http://127.0.0.1:4711", "secret", fixture)

    assert captured.value.retained_outcome() == {
        "errorCode": "action-state-error",
        "errorType": "ActionStateError",
        "stateCode": "already-completed",
    }


def test_run_download_reuses_active_persisted_transfer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = {"hash": "b" * 32, "name": "sample.bin", "size": 1234}
    monkeypatch.setattr(
        sa,
        "_http_optional",
        lambda *_args: {
            "data": {
                "hash": "B" * 32,
                "sizeBytes": 1234,
                "state": "downloading",
                "stopped": False,
            }
        },
    )
    monkeypatch.setattr(
        sa,
        "_http",
        lambda *_args, **_kwargs: pytest.fail("active transfer must not be re-added"),
    )

    result = sa.run_download("http://127.0.0.1:4711", "secret", fixture)

    assert result == {"added": False, "reused": True, "resumed": False}


def test_run_download_resumes_paused_persisted_transfer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, object]] = []
    fixture = {"hash": "c" * 32, "name": "sample.bin", "size": 1234}
    monkeypatch.setattr(
        sa,
        "_http_optional",
        lambda *_args: {
            "data": {
                "hash": "c" * 32,
                "sizeBytes": 1234,
                "state": "paused",
                "stopped": False,
            }
        },
    )
    monkeypatch.setattr(
        sa,
        "_http",
        lambda _base, _key, path, method="GET", body=None: calls.append(
            (path, method, body)
        ),
    )

    result = sa.run_download("http://127.0.0.1:4711", "secret", fixture)

    assert result == {"added": False, "reused": True, "resumed": True}
    assert calls == [
        (
            f"/api/v1/transfers/{'c' * 32}/operations/resume",
            "POST",
            None,
        )
    ]


@pytest.mark.parametrize(
    ("transfer", "message"),
    [
        (
            {"hash": "d" * 32, "sizeBytes": 1235, "state": "downloading"},
            "size does not match",
        ),
        (
            {
                "hash": "d" * 32,
                "sizeBytes": 1234,
                "state": "paused",
                "stopped": True,
            },
            "is stopped",
        ),
        (
            {"hash": "d" * 32, "sizeBytes": 1234, "state": "completed"},
            "already completed",
        ),
        (
            {"hash": "d" * 32, "sizeBytes": 1234, "state": "hashing"},
            "is not runnable",
        ),
    ],
)
def test_run_download_rejects_unusable_persisted_transfer(
    monkeypatch: pytest.MonkeyPatch,
    transfer: dict[str, object],
    message: str,
) -> None:
    fixture = {"hash": "d" * 32, "name": "sample.bin", "size": 1234}
    monkeypatch.setattr(sa, "_http_optional", lambda *_args: {"data": transfer})

    with pytest.raises(RuntimeError, match=message):
        sa.run_download("http://127.0.0.1:4711", "secret", fixture)


def test_run_download_retains_lookup_http_failure_taxonomy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = {"hash": "e" * 32, "name": "sample.bin", "size": 1234}
    error = urllib.error.HTTPError(
        "http://127.0.0.1:4711/api/v1/transfers/private",
        409,
        "Conflict",
        None,
        io.BytesIO(
            json.dumps(
                {
                    "error": {
                        "code": "transfer-state-conflict",
                        "message": "private fixture detail",
                    }
                }
            ).encode()
        ),
    )
    monkeypatch.setattr(sa, "_http", lambda *_args, **_kwargs: (_ for _ in ()).throw(error))

    with pytest.raises(sa.ActionHttpError) as captured:
        sa.run_download("http://127.0.0.1:4711", "secret", fixture)

    assert captured.value.retained_outcome() == {
        "errorCode": "action-http-error",
        "errorType": "ActionHttpError",
        "operation": "lookup",
        "httpStatus": 409,
        "apiErrorCode": "transfer-state-conflict",
    }
    assert "private fixture detail" not in json.dumps(captured.value.retained_outcome())


def test_default_action_set_one_search_per_method_plus_downloads() -> None:
    actions = sa.default_action_set(
        ["ubuntu", "debian"],
        [{"hash": "b" * 32, "name": "n", "size": 10}],
        methods=("server", "global", "kad"),
    )
    kinds = [a.kind for a in actions]
    assert kinds == ["search", "search", "search", "download"]
    assert [a.params["method"] for a in actions[:3]] == ["server", "global", "kad"]
    # round-robins the terms across the methods
    assert [a.params["query"] for a in actions[:3]] == ["ubuntu", "debian", "ubuntu"]
    assert [action.id for action in actions] == [
        "action-0001",
        "action-0002",
        "action-0003",
        "action-0004",
    ]


def test_default_action_set_applies_document_filter_to_every_search() -> None:
    actions = sa.default_action_set(
        ["linux"],
        [],
        methods=("server", "global", "kad"),
        search_options={"type": "doc", "extension": "pdf", "minAvailability": 1},
    )

    assert all(action.params["query"] == "linux" for action in actions)
    assert all(action.params["type"] == "doc" for action in actions)
    assert all(action.params["extension"] == "pdf" for action in actions)
    assert all(action.params["minAvailability"] == 1 for action in actions)


def test_execute_action_set_redacts_private_inputs_from_retained_results() -> None:
    private_hash = "0123456789abcdef0123456789abcdef"
    actions = sa.default_action_set(
        ["private linux documents"],
        [{"hash": private_hash, "name": "private-title.pdf", "size": 10}],
        methods=("server",),
    )
    markers: list[dict] = []

    def runner(action: sa.ScriptedAction) -> dict:
        if action.kind == "search":
            return {"query": action.params["query"], "message": r"unrelated X:\secret\response.txt"}
        return {
            "hash": action.params["hash"],
            "message": f"private-title.pdf {private_hash[:8]} added",
        }

    results = sa.execute_action_set(actions, runner, markers.append, sleep=lambda _s: None)
    retained = json.dumps({"markers": markers, "results": results}).casefold()
    assert "private linux documents" not in retained
    assert "private-title.pdf" not in retained
    assert private_hash not in retained
    assert private_hash[:8] not in retained
    assert "secret" not in retained
    assert [result["actionId"] for result in results] == ["action-0001", "action-0002"]


def test_execute_action_set_emits_begin_end_markers_and_spaces() -> None:
    actions = sa.default_action_set(["ubuntu"], [{"hash": "c" * 32, "name": "n", "size": 5}], methods=("server",))
    markers: list[dict] = []
    slept: list[float] = []

    def runner(action: sa.ScriptedAction) -> dict:
        return {"ran": action.id}

    results = sa.execute_action_set(
        actions, runner, markers.append, spacing_seconds=7.0, sleep=slept.append
    )
    # one begin + one end per action, in order, correlatable by actionId
    assert [m["marker"] for m in markers] == ["begin", "end", "begin", "end"]
    assert {m["actionId"] for m in markers} == {a.id for a in actions}
    assert all(m["schema"] == sa.MARKER_SCHEMA and m["ts_utc"].endswith("Z") for m in markers)
    assert [r["status"] for r in results] == ["ok", "ok"]
    # spaces between actions but not after the last one
    assert slept == [7.0]


def test_execute_action_set_markers_carry_search_method() -> None:
    # The offline diff selects the method-aware coverage gate from the marker.
    actions = sa.default_action_set(
        ["ubuntu"], [{"hash": "d" * 32, "name": "n", "size": 5}], methods=("server", "kad")
    )
    markers: list[dict] = []
    sa.execute_action_set(actions, lambda _a: {}, markers.append, sleep=lambda _s: None)
    search_markers = [m for m in markers if m["kind"] == "search"]
    download_markers = [m for m in markers if m["kind"] == "download"]
    assert [m["method"] for m in search_markers] == ["server", "server", "kad", "kad"]
    assert all("method" not in m for m in download_markers)


def test_execute_action_set_isolates_a_failing_action() -> None:
    actions = sa.default_action_set(["ubuntu", "debian"], [], methods=("server", "global"))
    markers: list[dict] = []

    def runner(action: sa.ScriptedAction) -> dict:
        if action.params["method"] == "server":
            raise RuntimeError(r"private fixture at X:\secret\title.pdf")
        return {"ok": True}

    results = sa.execute_action_set(actions, runner, markers.append, sleep=lambda _s: None)
    assert [r["status"] for r in results] == ["error", "ok"]
    end_markers = [m for m in markers if m["marker"] == "end"]
    assert end_markers[0]["status"] == "error"
    assert end_markers[0]["outcome"] == {
        "errorCode": "action-runner-exception",
        "errorType": "RuntimeError",
    }
    retained = json.dumps({"markers": markers, "results": results})
    assert "private fixture" not in retained
    assert "secret" not in retained


def test_execute_action_set_retains_structured_http_failure() -> None:
    actions = sa.default_action_set(
        [], [{"hash": "f" * 32, "name": "private.bin", "size": 5}]
    )
    markers: list[dict] = []

    results = sa.execute_action_set(
        actions,
        lambda _action: (_ for _ in ()).throw(
            sa.ActionHttpError("resume", 409, "transfer-not-paused")
        ),
        markers.append,
    )

    assert results == [
        {
            "actionId": "action-0001",
            "status": "error",
            "outcome": {
                "errorCode": "action-http-error",
                "errorType": "ActionHttpError",
                "operation": "resume",
                "httpStatus": 409,
                "apiErrorCode": "transfer-not-paused",
            },
        }
    ]


def test_execute_action_set_retains_structured_state_failure() -> None:
    actions = sa.default_action_set(
        [], [{"hash": "f" * 32, "name": "private.bin", "size": 5}]
    )

    results = sa.execute_action_set(
        actions,
        lambda _action: (_ for _ in ()).throw(
            sa.ActionStateError("already-completed", "private fixture completed")
        ),
        lambda _marker: None,
    )

    assert results[0]["outcome"] == {
        "errorCode": "action-state-error",
        "errorType": "ActionStateError",
        "stateCode": "already-completed",
    }


def test_verify_completed_file_checks_size_ed2k_and_computes_sha256(tmp_path: Path) -> None:
    payload = tmp_path / "completed.bin"
    payload.write_bytes(b"abc")

    result = sa.verify_completed_file(
        payload,
        expected_size=3,
        expected_ed2k_hash="a448017aaf21d8525fc10ae87aa6729d",
    )

    assert result.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert result.sanitized_result() == {
        "status": "verified",
        "sizeBytes": 3,
        "sizeVerified": True,
        "ed2kVerified": True,
        "sha256Computed": True,
    }


def test_verify_completed_file_rejects_wrong_hash_without_exposing_it(tmp_path: Path) -> None:
    payload = tmp_path / "completed.bin"
    payload.write_bytes(b"abc")

    with pytest.raises(RuntimeError, match="eD2K hash does not match") as error:
        sa.verify_completed_file(payload, expected_size=3, expected_ed2k_hash="0" * 32)

    assert "0" * 8 not in str(error.value)


def test_wait_for_completed_file_accepts_client_specific_locator(tmp_path: Path) -> None:
    payload = tmp_path / "client-incoming" / "completed.bin"
    payload.parent.mkdir()
    payload.write_bytes(b"abc")
    probes = iter([None, None, payload])
    clock_values = iter([0.0, 0.0, 0.5, 1.0])
    slept: list[float] = []

    result = sa.wait_for_completed_file(
        lambda: next(probes),
        expected_size=3,
        expected_ed2k_hash="a448017aaf21d8525fc10ae87aa6729d",
        timeout_seconds=2.0,
        interval_seconds=0.5,
        sleep=slept.append,
        monotonic=lambda: next(clock_values),
    )

    assert result.path == payload.resolve()
    assert slept == [0.5, 0.5]


def test_verify_matching_sha256_returns_only_sanitized_parity_proof(tmp_path: Path) -> None:
    digest = "a" * 64
    first = sa.CompletedFileVerification(tmp_path / "first", 3, "1" * 32, digest)
    second = sa.CompletedFileVerification(tmp_path / "second", 3, "1" * 32, digest)

    result = sa.verify_matching_sha256([first, second])

    assert result == {"fileCount": 2, "sha256Matched": True}
    assert digest not in json.dumps(result)
