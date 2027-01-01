from __future__ import annotations

from contextlib import contextmanager, nullcontext
import json
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

from emule_test_harness import rust_mobile_package as mobile


BASE = "http://127.0.0.1:12345"
IDENTITY = {"version": "0.1.2", "build": "release", "platform": "x64",
            "sourceRevision": "a" * 40, "channel": "stable"}
KEY = "private-test-value"


@pytest.fixture
def browsers(monkeypatch):
    engines = SimpleNamespace(chromium=MagicMock(), webkit=MagicMock())
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "playwright.sync_api",
                        SimpleNamespace(sync_playwright=lambda: nullcontext(engines)))
    monkeypatch.setattr(mobile.webui, "api_data", lambda *_: IDENTITY)
    monkeypatch.setattr(mobile.webui, "_download_rows", lambda *_: [])
    return engines


def test_preflight_requires_both_engines_and_redacts_launch_failure(browsers):
    browsers.webkit.launch.side_effect = RuntimeError(KEY)
    with pytest.raises(mobile.MobileProofFailure) as failure:
        mobile.require_mobile_browsers()
    browsers.chromium.launch.return_value.close.assert_called_once()
    assert failure.value.package_smoke_diagnostics == {
        "phase": "webui-mobile", "browserPhase": "browser-preflight", "engine": "webkit"}
    assert KEY not in str(failure.value)


@pytest.mark.parametrize("fault", ["remote", "query", "port", "nightly", "identity", "occupied"])
def test_refuse_nonlocal_mismatched_or_occupied_target(monkeypatch, browsers, fault):
    base = {"remote": "http://localhost:12345", "query": BASE + "/?x=1",
            "port": "http://127.0.0.1:65536"}.get(fault, BASE)
    identity = IDENTITY.copy()
    if fault == "nightly":
        identity.update(channel="nightly")
    if fault == "identity":
        identity.update(sourceRevision="b" * 40)
    reads = Mock(return_value=IDENTITY)
    monkeypatch.setattr(mobile.webui, "api_data", reads)
    if fault == "occupied":
        monkeypatch.setattr(mobile.webui, "_download_rows", lambda *_: [{"id": "5"}])
    with pytest.raises(mobile.MobileProofFailure) as failure:
        mobile.run_mobile_proof(base_url=base, api_key=KEY, identity=identity)
    if fault not in {"identity", "occupied"}:
        reads.assert_not_called()
    browsers.chromium.launch.return_value.new_context.assert_not_called()
    assert failure.value.package_smoke_diagnostics["browserPhase"] == ("baseline" if fault == "occupied" else "identity")


@pytest.mark.parametrize("fault", ["width", "mouse", "untrusted", "truthy", "tap"])
def test_phone_probe_blocks_credentials_on_mismatch(monkeypatch, browsers, fault):
    browser = browsers.chromium.launch.return_value
    context = browser.new_context.return_value
    page = context.new_page.return_value
    field = page.get_by_placeholder.return_value
    probe = field.evaluate_handle.return_value
    sample = {"width": 320, "pointer": True, "touch": True}
    if fault == "tap":
        field.tap.side_effect = RuntimeError(KEY)
    else:
        sample.update({"width": {"width": 390}, "mouse": {"pointer": False},
                       "untrusted": {"touch": False}, "truthy": {"touch": 1}}[fault])
    probe.json_value.return_value = sample
    submit = Mock(side_effect=AssertionError("Unexpected sign-in"))
    monkeypatch.setattr(mobile.webui, "submit_api_key", submit)

    with pytest.raises(mobile.MobileProofFailure) as failure:
        mobile.run_mobile_proof(base_url=BASE, api_key=KEY, identity=IDENTITY)
    submit.assert_not_called()
    assert failure.value.package_smoke_diagnostics == {
        "phase": "webui-mobile", "browserPhase": "phone-input", "engine": "chromium", "width": 320}
    assert KEY not in str(failure.value)
    field.tap.assert_called_once()
    probe.dispose.assert_called_once()
    context.close.assert_called_once()


def test_touch_contexts_are_isolated_and_have_unique_source_free_fixtures(monkeypatch, browsers):
    for engine in (browsers.chromium, browsers.webkit):
        page = engine.launch.return_value.new_context.return_value.new_page.return_value
        probe = page.get_by_placeholder.return_value.evaluate_handle.return_value
        probe.json_value.side_effect = [{"width": width, "pointer": True, "touch": True} for width in (320, 390)]
    fixtures = []
    monkeypatch.setattr(mobile, "_administration", Mock())
    monkeypatch.setattr(mobile, "_interruption", lambda _, routes, key, links, digest, progress: fixtures.extend(links))
    proof = mobile.run_mobile_proof(base_url=BASE, api_key=KEY, identity=IDENTITY)
    assert proof == {"status": "passed", "cases": [
        {"engine": engine, "width": width, "administration": True, "settingsRestored": True,
         "sessionInterrupted": True, "cleanup": True}
        for engine in ("chromium", "webkit") for width in (320, 390)]}
    assert len(fixtures) == len({link.split("|")[4] for link in fixtures}) == 16
    assert all(link.startswith("ed2k://|file|") and link.split("|")[3::2] == ["1", "/"] for link in fixtures)
    for engine in (browsers.chromium, browsers.webkit):
        browser = engine.launch.return_value
        assert browser.new_context.call_args_list == [
            call(viewport={"width": width, "height": 844}, is_mobile=True, has_touch=True, service_workers="block")
            for width in (320, 390)]
        context = browser.new_context.return_value
        assert context.route.call_count == context.close.call_count == 2
        browser.close.assert_called_once()


@pytest.mark.parametrize("fault", ["missing", "duplicate", "engine", "width", "flag", "failed", "private"])
def test_mobile_receipt_rejects_missing_or_unsafe_fields(fault):
    cases = [{"engine": engine, "width": width, "administration": True, "settingsRestored": True,
              "sessionInterrupted": True, "cleanup": True}
             for engine in ("chromium", "webkit") for width in (320, 390)]
    if fault == "missing":
        cases.pop()
    elif fault == "duplicate":
        cases[0] = cases[1]
    else:
        cases[0].update({"engine": {"engine": "firefox"}, "width": {"width": 320.0}, "flag": {"cleanup": 1},
                         "failed": {"settingsRestored": False}, "private": {"headers": KEY}}[fault])
    with pytest.raises(mobile.MobileProofFailure) as failure:
        mobile.require_mobile_evidence({"status": "passed", "cases": cases})
    assert KEY not in json.dumps(failure.value.package_smoke_diagnostics)


def _route(method, url, body=None):
    route = Mock()
    route.request = SimpleNamespace(method=method, url=url, post_data_json=body)
    return route


@pytest.mark.parametrize("fault", ["origin", "diagnostics", "settings", "early", "wrong-order", "active", "replay"])
def test_routes_reject_unowned_requests(fault):
    links, _ = mobile._fixtures("chromium", 320)
    routes = mobile._Routes(BASE, links)
    routes.submit = fault != "early"
    request = _route("POST", BASE + "/api/v1/downloads", routes.expected[0])
    if fault == "origin":
        request = _route("GET", BASE + "0/api/v1/app")
    if fault == "diagnostics":
        request = _route("POST", BASE + "/api/v1/diagnostics/crash-tests")
    if fault == "settings":
        request = _route("PATCH", BASE + "/api/v1/settings")
    if fault == "wrong-order":
        request.request.post_data_json = routes.expected[1]
    if fault == "active":
        request.request.post_data_json = {**routes.expected[0], "intent": "started"}
    if fault == "replay":
        routes.posts.extend(routes.expected)
    routes.intercept(request)
    request.abort.assert_called_once()
    request.continue_.assert_not_called()
    request.fulfill.assert_not_called()
    assert routes.blocked


def _settings_body(revision):
    return {"expectedRevision": str(revision), "set": {"transfers": {"uploadLimitBytesPerSecond": 1}}}


@pytest.mark.parametrize("fault", ["missing", "stale", "unrelated", "malformed", "boolean", "repeat", "nested"])
def test_phone_settings_allows_one_exact_write_per_save(monkeypatch, fault):
    routes = mobile._Routes(BASE, [])
    expected = _settings_body(9)
    url = BASE + "/api/v1/settings"
    incoming = {"missing": None, "stale": _settings_body(8),
                "unrelated": {**expected, "reset": ["network.autoConnect"]},
                "boolean": {"expectedRevision": "9", "set": {"transfers": {"uploadLimitBytesPerSecond": True}}}}
    wrong = _route("PATCH", url, incoming.get(fault, expected))
    if fault == "malformed":
        class Invalid:
            method = "PATCH"
            url = BASE + "/api/v1/settings"

            @property
            def post_data_json(self):
                raise ValueError(KEY)

        wrong.request = Invalid()

    def submit(page, body, timeout):
        assert body == expected
        if fault == "nested":
            routes.save_settings(page, body, timeout)
        if fault == "repeat":
            first = _route("PATCH", url, expected)
            routes.intercept(first)
            first.continue_.assert_called_once()
        routes.intercept(wrong)
        return {}

    monkeypatch.setattr(mobile.webui, "_save_settings_form", submit)
    with pytest.raises(RuntimeError) as failure:
        routes.save_settings(Mock(), expected, 1)
    assert KEY not in str(failure.value)
    if fault != "nested":
        wrong.abort.assert_called_once()
    wrong.continue_.assert_not_called()
    assert routes.edits == int(fault == "repeat") and routes.settings is None


def test_phone_aborted_save_cannot_leave_a_write_armed(monkeypatch):
    routes = mobile._Routes(BASE, [])
    monkeypatch.setattr(mobile.webui, "_save_settings_form", Mock(side_effect=RuntimeError("cancelled")))
    with pytest.raises(RuntimeError, match="cancelled"):
        routes.save_settings(Mock(), _settings_body(9), 1)
    late = _route("PATCH", BASE + "/api/v1/settings", _settings_body(9))
    routes.intercept(late)
    late.abort.assert_called_once()
    assert routes.edits == 0 and routes.settings is None


@pytest.mark.parametrize("fault", [None, "read-error", "not-restored"])
def test_phone_administration_requires_protected_reads_and_reversible_settings(monkeypatch, fault):
    page = Mock()
    routes = mobile._Routes(BASE, [])
    endpoints = iter(("settings/surface", "servers", "kad/nodes", "categories", "friends", "logs", "diagnostics"))

    @contextmanager
    def observe(predicate):
        endpoint = next(endpoints)
        response = SimpleNamespace(url=f"{BASE}/api/v1/{endpoint}?limit=100", request=SimpleNamespace(method="GET"),
                                   status=403 if fault == "read-error" and endpoint == "friends" else 200,
                                   json=lambda: {"data": []})
        assert predicate(response)
        yield SimpleNamespace(value=response)

    def submit(_, body, timeout):
        patch = _route("PATCH", BASE + "/api/v1/settings", body)
        routes.intercept(patch)
        patch.continue_.assert_called_once()
        return {}

    def settings(_, *, navigate, verify_edits, save, **kwargs):
        assert navigate is mobile._navigate and verify_edits and routes.settings is None
        for revision in (9, 10):
            save(page, _settings_body(revision), 1)
            assert routes.settings is None
        return {"ok": True, "writes": 2, "restored": fault != "not-restored"}

    monkeypatch.setattr(mobile.webui, "_save_settings_form", submit)
    page.expect_response.side_effect = observe
    monkeypatch.setattr(mobile.webui, "_verify_settings_form", settings)
    with (pytest.raises(RuntimeError) if fault else nullcontext()):
        mobile._administration(page, routes, KEY, {})
    if not fault:
        assert list(endpoints) == [] and routes.edits == 2 and not routes.settings
        page.get_by_role.assert_any_call("navigation", name="Phone views", exact=True)
        page.get_by_role.assert_any_call("navigation", name="More views", exact=True)
        page.get_by_role.assert_any_call("button", name="Friends", exact=True)


@pytest.mark.parametrize("fault", [None, "receipt", "wrong-job", "key", "draft", "replay", "retained", "notice",
                                   "remove-error", "read-error", "post-read-error"])
def test_interrupted_submit_uses_real_create_only_once_and_cleans_only_owned_job(monkeypatch, fault):
    links, digest = mobile._fixtures("webkit", 390)
    routes = mobile._Routes(BASE, links)
    queue, removed = [], []
    row = {"id": "11", "hash": digest, "sizeBytes": 1, "intent": "stopped", "category": None}
    receipt = SimpleNamespace(status=201, ok=True, request=SimpleNamespace(method="POST"),
                              url=BASE + "/api/v1/downloads",
                              json=lambda: {"data": {**row, "id": "0"} if fault == "receipt" else row})
    page = Mock()
    page.evaluate.return_value = None
    page.get_by_placeholder.return_value.input_value.return_value = KEY if fault == "key" else ""
    page.get_by_label.return_value.count.return_value = 0
    page.get_by_label.return_value.input_value.return_value = links[2] if fault == "draft" else ""
    if fault == "notice":
        page.get_by_text.return_value.wait_for.side_effect = RuntimeError("missing notice")

    @contextmanager
    def submit(predicate):
        assert predicate(receipt)
        yield SimpleNamespace(value=receipt)
        first, second = [_route("POST", receipt.url, body) for body in routes.expected]
        routes.intercept(first)
        first.continue_.assert_called_once()
        queue.append({**row, "hash": "b" * 32} if fault == "wrong-job" else row)
        routes.intercept(second)
        assert second.fulfill.call_args.kwargs["status"] == 401
        second.continue_.assert_not_called()

    def sign_in(*args, **kwargs):
        if fault == "replay":
            routes.intercept(_route("POST", receipt.url, routes.expected[0]))

    progress = {}

    def read(*_):
        if progress.get("phase") == "cleanup" and (
                (fault == "read-error" and not removed) or (fault == "post-read-error" and removed)):
            raise RuntimeError("queue unavailable")
        return queue

    def remove(base_url, key, download_id):
        assert (base_url, key, download_id) == (BASE, KEY, "11")
        removed.append(download_id)
        if fault == "remove-error":
            raise RuntimeError("delete failed")
        if fault != "retained":
            queue.clear()

    page.expect_response.side_effect = submit
    monkeypatch.setattr(mobile.webui, "submit_api_key", sign_in)
    monkeypatch.setattr(mobile.webui, "_download_rows", read)
    monkeypatch.setattr(mobile.webui, "remove_confirmed_download", remove)
    with (pytest.raises(RuntimeError) if fault else nullcontext()):
        mobile._interruption(page, routes, KEY, links, digest, progress)
    assert removed == ([] if fault in {"receipt", "wrong-job", "read-error"} else ["11"])
    if fault in {"remove-error", "read-error", "post-read-error", "retained", "wrong-job"}:
        assert progress["phase"] == "cleanup"
    if fault == "notice":
        assert progress["phase"] == "session-interruption"
    if not fault:
        assert not queue and not routes.blocked
        page.get_by_label.return_value.fill.assert_called_once_with("\n".join(links))
        page.get_by_text.assert_any_call("check link 2 of 4 in Downloads")
        page.get_by_text.assert_any_call("Links 3–4 were not attempted")
