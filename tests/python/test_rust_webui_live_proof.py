from __future__ import annotations

import pytest

from emule_test_harness import rust_webui_live_proof


@pytest.mark.parametrize("wrong_source", [False, True])
@pytest.mark.parametrize("capture", [False, True])
@pytest.mark.parametrize("visible_key", [False, True])
def test_about_identity_requires_rendered_package_values_and_closes_details(tmp_path, wrong_source, capture, visible_key):
    expected = {"version": "0.1.0-beta.2", "channel": "nightly", "platform": "arm64",
                "build": "release", "sourceRevision": "a" * 40}
    labels = {"Version": "version", "Channel": "channel", "Architecture": "platform",
              "Build": "build", "Source commit": "sourceRevision"}
    clicks = []
    navigation = []
    image = tmp_path / "public.png" if capture else None

    class Field:
        def __init__(self, label):
            self.key = labels[label]

        def locator(self, selector):
            assert selector == "xpath=following-sibling::dd[1]"
            return self

        def wait_for(self, *, state):
            assert state == "visible"

        def inner_text(self):
            return "b" * 40 if wrong_source and self.key == "sourceRevision" else expected[self.key]

    class Details:
        def locator(self, selector):
            assert selector == "summary"
            return self

        def click(self):
            clicks.append("toggle")

        def get_by_text(self, label, *, exact):
            assert exact
            return Field(label)

    class Page:
        def get_by_label(self, label, *, exact):
            assert label == "About this build" and exact
            return Details()

        def set_viewport_size(self, viewport):
            assert viewport == {"width": 1280, "height": 720}

        def get_by_role(self, role, *, name, exact):
            assert exact and name == "Search" and role in {"link", "heading"}
            class Navigation:
                def count(self):
                    return 1

                def click(self, **kwargs):
                    navigation.append(name)

                def wait_for(self, **kwargs):
                    assert kwargs == {"state": "visible"}
            return Navigation()

        def get_by_placeholder(self, placeholder):
            assert placeholder == "X-API-Key"
            class Key:
                def is_visible(self):
                    return visible_key
            return Key()

        def screenshot(self, **kwargs):
            assert kwargs == {"path": str(image), "type": "png", "full_page": False,
                              "animations": "disabled", "caret": "hide"}
            image.write_bytes(b"synthetic screenshot bytes")

    if capture and visible_key:
        with pytest.raises(RuntimeError, match="authentication form"):
            rust_webui_live_proof.verify_about_build_identity(Page(), expected, public_capture_path=image)
    elif wrong_source:
        with pytest.raises(RuntimeError, match="Rendered About build identity"):
            rust_webui_live_proof.verify_about_build_identity(Page(), expected, public_capture_path=image)
    else:
        assert rust_webui_live_proof.verify_about_build_identity(Page(), expected, public_capture_path=image) == expected
    assert clicks == ([] if capture and visible_key else ["toggle", "toggle"])
    assert navigation == (["Search"] if capture else [])
    assert (tmp_path / "public.png").exists() == (capture and not visible_key and not wrong_source)


def test_generic_live_proof_cannot_enable_public_capture_without_package_identity(tmp_path):
    with pytest.raises(ValueError, match="strict synthetic native-package proof"):
        rust_webui_live_proof.run_webui_live_proof(
            base_url="http://127.0.0.1:1234", api_key="synthetic", report_path=tmp_path / "report.json",
            steady_seconds=1, tab_wait_seconds=0.1, timeout_seconds=1, max_main_thread_busy_ratio=1,
            public_capture_path=tmp_path / "public.png")
    assert not (tmp_path / "public.png").exists()


@pytest.mark.parametrize("mode", ["missing-identity", "remote", "interactive", "other-root"])
def test_category_proof_is_confined_to_a_strict_local_package(mode, tmp_path):
    with pytest.raises(ValueError, match="Category edits require"):
        rust_webui_live_proof.run_webui_live_proof(
            base_url="http://192.0.2.1:1111" if mode == "remote" else "http://127.0.0.1:1111",
            api_key="synthetic", report_path=tmp_path / "report.json", steady_seconds=1,
            tab_wait_seconds=0.1, timeout_seconds=1, max_main_thread_busy_ratio=1,
            navigation_only=mode != "interactive",
            expected_app_identity=None if mode == "missing-identity" else {"version": "0.1.1"},
            category_root=tmp_path.parent if mode == "other-root" else tmp_path,
        )
    assert not (tmp_path / "report.json").exists()


def test_native_category_proof_will_not_write_to_an_existing_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(rust_webui_live_proof, "api_data", lambda *args: [{"name": "Existing"}])
    with pytest.raises(RuntimeError, match="empty category list"):
        rust_webui_live_proof._verify_package_category_edits(
            None, base_url="http://127.0.0.1:1111", api_key="synthetic", root=tmp_path, timeout_ms=500,
        )
    assert not list(tmp_path.iterdir())


def test_browser_api_key_scripts_use_tab_scoped_storage() -> None:
    write_script = rust_webui_live_proof.browser_api_key_write_script('stale "key"')
    read_script = rust_webui_live_proof.browser_api_key_read_script()

    assert write_script == (
        'sessionStorage.setItem("emulebb.webui.apiKey", "stale \\"key\\"");'
    )
    assert read_script == '() => sessionStorage.getItem("emulebb.webui.apiKey")'
    assert "localStorage" not in write_script
    assert "localStorage" not in read_script


INVALID_FILE_LINK_RECEIPTS = (
    "body", "body-cleanup", "creation-200", "creation-id", "creation-hash", "redownload",
    "missing-category", "wrong-category", "creation-category", "creation-intent", "redownload-number",
)


@pytest.mark.parametrize("failure", [
    None, "automatic", "cancel", "size", "hash", "duplicate", "cleanup", "persisted-category",
    "delayed-prefill", "wrong-prefill", *INVALID_FILE_LINK_RECEIPTS,
])
def test_file_link_confirmation_requires_real_request_shape_and_persisted_hash_size(monkeypatch, failure):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from urllib.parse import parse_qs, urlparse
    from emule_test_harness import rust_local_ed2k

    file_hash = "00112233445566778899aabbccddeeff"
    link = f"ed2k://|file|Android%20Intent%20Sample.bin|1|{file_hash}|/"
    baseline = [{"id": "7", "hash": "b" * 32, "sizeBytes": 262144, "state": "completed"}]
    items = list(baseline)
    calls, removals = [], []
    cleanup = {}
    progress = {}

    class Page:
        authenticated = False
        value = ""
        observer = None
        confirmed = False

        def on(self, event, callback):
            assert event == "request"
            self.observer = callback

        def remove_listener(self, event, callback):
            assert event == "request" and callback is self.observer
            self.observer = None

        def post(self):
            body = {"source": {"type": "ed2k-link", "link": link}, "intent": "stopped",
                    "category": None, "redownload": failure == "redownload"}
            if failure == "missing-category":
                del body["category"]
            if failure == "wrong-category":
                body["category"] = "Unexpected"
            if failure == "redownload-number":
                body["redownload"] = 0
            if failure in {"body", "body-cleanup"}:
                body = {"source": {"type": "ed2k-link"}, "intent": "stopped"}
            self.observer(SimpleNamespace(method="POST", url="http://127.0.0.1:1234/api/v1/downloads",
                                          post_data_json=body))
            items.append({"id": "8", "hash": "c" * 32 if failure == "hash" else file_hash,
                          "sizeBytes": 2 if failure == "size" else 1, "intent": "stopped",
                          "category": "Unexpected" if failure == "persisted-category" else None})

        def goto(self, url, **kwargs):
            self.value = parse_qs(urlparse(url).fragment)["ed2k"][0]
            if self.authenticated and failure in {"delayed-prefill", "wrong-prefill"}:
                self.value = ""  # The input remains mounted until hashchange updates the form.
            if failure == "automatic" or failure == "duplicate" and self.confirmed:
                self.post()

        def get_by_role(self, role, *, name, **kwargs):
            return self.control(name)

        def get_by_placeholder(self, name):
            assert name == "X-API-Key"
            return self.control("key")

        def get_by_label(self, name, **kwargs):
            assert name in {"eD2K links", "Stopped"}
            return self.control(name)

        def control(self, name):
            def click(**kwargs):
                calls.append(name)
                if name == "Connect":
                    self.authenticated = True
                elif name == "Cancel links":
                    self.value = ""
                    if failure == "cancel":
                        self.post()
                elif name == "Add links":
                    assert self.authenticated
                    self.confirmed = True
                    self.post()
            def wait_for(**kwargs):
                if name == "Cancel links" and failure in {"delayed-prefill", "wrong-prefill"}:
                    self.value = link if failure == "delayed-prefill" else "different"

            return SimpleNamespace(wait_for=wait_for, input_value=lambda: self.value,
                                   fill=lambda value: None, check=lambda **kwargs: None, click=click)

        def wait_for_function(self, value, **kwargs):
            assert value == "location.hash === ''"

        def wait_for_timeout(self, duration):
            assert duration == 1000

        @contextmanager
        def expect_response(self, predicate, **kwargs):
            response = SimpleNamespace(ok=True, status=200 if failure == "creation-200" else 201,
                                       request=SimpleNamespace(method="POST"),
                                       url="http://127.0.0.1:1234/api/v1/downloads",
                                       json=lambda: {"data": {"id": "0" if failure == "creation-id" else "8",
                                           "hash": "c" * 32 if failure == "creation-hash" else file_hash, "sizeBytes": 1,
                                           "intent": "started" if failure == "creation-intent" else "stopped",
                                           "category": "Unexpected" if failure == "creation-category" else None}})
            assert predicate(response)
            yield SimpleNamespace(value=response)

    monkeypatch.setattr(rust_webui_live_proof, "api_document", lambda *args: {
        "data": list(items), "meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None}})

    def wait(description, timeout_seconds, probe):
        result = probe()
        if result is None:
            raise RuntimeError("confirmed file-link transfer was not persisted")
        return result

    def delete(base, method, path, key, body, *, expected_status):
        removals.append(body)
        assert method == "POST" and path == "/api/v1/downloads/remove"
        assert expected_status == 207
        assert body == {"ids": ["8"], "deleteData": True}
        if failure in {"cleanup", "body-cleanup"}:
            raise ValueError("synthetic-private-key-not-for-receipts")
        items[:] = [item for item in items if item["id"] != "8"]
        return {"data": [{"id": "8", "status": "accepted", "httpStatus": 200}]}

    monkeypatch.setattr(rust_webui_live_proof, "_wait_for_api", wait)
    monkeypatch.setattr(rust_local_ed2k, "request_json", delete)
    kwargs = dict(base_url="http://127.0.0.1:1234", api_key="synthetic-private-key-not-for-receipts",
                  link=link, file_hash=file_hash, size_bytes=1, cleanup_evidence=cleanup, progress=progress)
    if failure in INVALID_FILE_LINK_RECEIPTS:
        with pytest.raises(RuntimeError, match="exact requested"):
            rust_webui_live_proof.file_link_confirmation(Page(), **kwargs)
        assert progress["phase"] == "confirm"
    elif failure not in {None, "delayed-prefill"}:
        message, phase = {
            "automatic": ("before authentication", "sign-in"),
            "cancel": ("cancellation", "cancel"),
            "size": ("not persisted", "verify-persistence"),
            "hash": ("not persisted", "verify-persistence"),
            "persisted-category": ("not persisted", "verify-persistence"),
            "duplicate": ("automatically changed", "repeat-navigation"),
            "cleanup": ("cleanup failed", "cleanup"),
            "wrong-prefill": ("restore the requested link", "confirm"),
        }[failure]
        with pytest.raises(RuntimeError, match=message):
            rust_webui_live_proof.file_link_confirmation(Page(), **kwargs)
        assert progress["phase"] == phase
    else:
        result = rust_webui_live_proof.file_link_confirmation(Page(), **kwargs)
        assert result["status"] == "passed" and result["downloadId"] == "8" and result["sizeBytes"] == 1
        from emule_test_harness.android_apk_lifecycle import FILE_LINK_BROWSER_REQUIRED_CHECKS
        assert FILE_LINK_BROWSER_REQUIRED_CHECKS == frozenset({
            "signInPreserved", "cancelWithoutEnqueue", "explicitConfirmation", "repeatedNavigationWithoutEnqueue"})
        assert all(result[name] is True for name in FILE_LINK_BROWSER_REQUIRED_CHECKS)
        assert calls == ["Connect", "Cancel links", "Add links", "Cancel links"]
    unreceipted = failure in {"automatic", "cancel", *INVALID_FILE_LINK_RECEIPTS}
    cleanup_failed = unreceipted or failure in {"duplicate", "cleanup"}
    assert cleanup["status"] == ("failed" if cleanup_failed else "passed")
    if unreceipted:
        assert removals == [], "an unreceipted enqueue must not grant deletion authority"
    if not cleanup_failed:
        assert items == baseline


@pytest.mark.parametrize("phase, operation", [
    ("handoff-navigation", "goto"),
    ("sign-in", "get_by_role.return_value.wait_for"),
    ("api-key-input", "get_by_placeholder.return_value.fill"),
    ("connect-submit", "get_by_role.return_value.click"),
    ("link-prefill", "get_by_label.return_value.wait_for"),
])
def test_file_link_sign_in_reports_only_the_interrupted_operation(monkeypatch, phase, operation):
    from operator import attrgetter
    from unittest.mock import Mock

    page = Mock()
    attrgetter(operation)(page).side_effect = TimeoutError("synthetic-private-browser-data")
    monkeypatch.setattr(rust_webui_live_proof, "_download_rows", lambda *_: [])
    progress, cleanup = {}, {}
    with pytest.raises(TimeoutError):
        rust_webui_live_proof.file_link_confirmation(
            page, base_url="http://127.0.0.1:1234", api_key="synthetic-private-key",
            link="ed2k://|file|Sample.bin|1|" + "b" * 32 + "|/", file_hash="b" * 32,
            size_bytes=1, cleanup_evidence=cleanup, progress=progress)
    assert progress == {"phase": phase}
    assert cleanup == {"status": "passed", "errorTypes": []}
    page.remove_listener.assert_called_once()


@pytest.mark.parametrize("fault", [None, "size", "redownload", "bad-id", "category", "duplicate"])
def test_stopped_link_receipt_binds_single_byte_fixture_to_one_confirmed_job(fault):
    from types import SimpleNamespace

    digest = "b" * 32
    link = f"ed2k://|file|Sample.bin|1|{digest}|/"
    request = rust_webui_live_proof.stopped_link_request(link)
    created = {"id": "1", "hash": digest, "sizeBytes": 1, "intent": "stopped", "category": None}
    if fault == "size":
        created["sizeBytes"] = True
    elif fault == "redownload":
        request["redownload"] = 0
    elif fault == "bad-id":
        created["id"] = "01"
    elif fault == "category":
        del created["category"]
    response = SimpleNamespace(status=201, ok=True, json=lambda: {"data": created})
    args = response, [request] * (2 if fault == "duplicate" else 1), link, digest, 1
    if fault:
        with pytest.raises(RuntimeError, match="exact requested"):
            rust_webui_live_proof.confirmed_stopped_link(*args)
    else:
        assert rust_webui_live_proof.confirmed_stopped_link(*args) == "1"


def test_file_link_browser_failure_receipt_never_contains_credentials(tmp_path, monkeypatch):
    import json
    import sys
    from types import SimpleNamespace

    key = "synthetic-private-key-not-for-receipts"
    identity = {"sourceRevision": "a" * 40, "version": "0.1.0-test", "channel": "development"}

    def fail():
        raise ValueError(key)

    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=fail))
    monkeypatch.setattr(rust_webui_live_proof, "api_data", lambda *args: identity)
    report = tmp_path / "browser.json"
    with pytest.raises(rust_webui_live_proof.FileLinkBrowserFailure, match="confirmation proof failed") as error:
        rust_webui_live_proof.run_file_link_browser_proof(base_url="http://127.0.0.1:1234", api_key=key,
            link="ed2k://|file|Sample.bin|1|" + "b" * 32 + "|/", file_hash="b" * 32, size_bytes=1,
            report_path=report, identity=identity)
    assert key not in report.read_text() and key not in str(error.value)
    assert json.loads(report.read_text())["errorType"] == "ValueError"
    assert json.loads(report.read_text())["failurePhase"] == "browser-launch"
    assert error.value.code == "file-link-browser-failed"


@pytest.mark.parametrize("installed", [False, True])
def test_file_link_browser_preflight_requires_offline_browser_bytes(tmp_path, monkeypatch, installed):
    from contextlib import contextmanager
    import sys
    from types import SimpleNamespace

    executable = tmp_path / "chromium"
    if installed:
        executable.write_bytes(b"synthetic browser executable")

    @contextmanager
    def playwright():
        yield SimpleNamespace(chromium=SimpleNamespace(executable_path=str(executable)))

    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=playwright))
    if installed:
        rust_webui_live_proof.require_file_link_browser()
    else:
        with pytest.raises(RuntimeError, match="installed offline Playwright/Chromium"):
            rust_webui_live_proof.require_file_link_browser()


def test_select_filtered_live_pdf_enforces_safe_shape_and_prefers_sources() -> None:
    selected = rust_webui_live_proof.select_filtered_live_pdf(
        [
            {"name": "manual.pdf", "hash": "a" * 32, "sizeBytes": 4096, "sources": 2},
            {"name": "popular.PDF", "hash": "b" * 32, "sizeBytes": 2048, "sources": 4},
            {"name": "too-large.pdf", "hash": "c" * 32, "sizeBytes": 5001, "sources": 99},
            {"name": "archive.zip", "hash": "d" * 32, "sizeBytes": 1024, "sources": 99},
            {"name": "..\\unsafe.pdf", "hash": "e" * 32, "sizeBytes": 1024, "sources": 99},
            {"name": "no-sources.pdf", "hash": "f" * 32, "sizeBytes": 1024, "sources": 0},
        ],
        5000,
    )

    assert selected == {
        "name": "popular.PDF",
        "hash": "b" * 32,
        "sizeBytes": 2048,
        "sources": 4,
    }


def test_matched_shared_catalog_requires_exact_fixture_identity() -> None:
    fixtures = (
        rust_webui_live_proof.ConsumerSharedFixture(
            name="root.txt",
            relative_path="root.txt",
            size_bytes=32,
            sha256="1" * 64,
        ),
        rust_webui_live_proof.ConsumerSharedFixture(
            name="nested.bin",
            relative_path="nested/nested.bin",
            size_bytes=64,
            sha256="2" * 64,
        ),
    )
    matched = rust_webui_live_proof._matched_shared_catalog(
        [
                {
                    "displayName": "nested.bin",
                    "sizeBytes": 64,
                    "hash": "b" * 32,
                },
                {
                    "displayName": "root.txt",
                    "sizeBytes": 32,
                    "hash": "a" * 32,
                },
        ],
        fixtures,
        lambda file_hash: {"hash": file_hash, "ed2kLink": "ed2k://|file|fixture|1|" + file_hash + "|/"},
    )

    assert matched == [
        {
            "name": "nested.bin",
            "relativePath": "nested/nested.bin",
            "sizeBytes": 64,
            "sha256": "2" * 64,
            "ed2kHash": "b" * 32,
        },
        {
            "name": "root.txt",
            "relativePath": "root.txt",
            "sizeBytes": 32,
            "sha256": "1" * 64,
            "ed2kHash": "a" * 32,
        },
    ]
    assert rust_webui_live_proof._matched_shared_catalog(
        [{"displayName": "root.txt", "sizeBytes": 31}], fixtures,
        lambda _file_hash: pytest.fail("incomplete collection must not request details"),
    ) is None


def test_consumer_nat_status_requires_both_default_mappings(monkeypatch) -> None:
    monkeypatch.setattr(
        rust_webui_live_proof,
        "api_data",
        lambda *_args: {
            "enabled": True,
            "gatewayDiscovered": True,
            "backend": "upnp",
            "lastError": None,
            "mappings": [
                {"name": "ed2k_tcp", "protocol": "tcp", "localAddr": "192.0.2.1:20019"},
                {"name": "kad_udp", "protocol": "udp", "localAddr": "192.0.2.1:20020"},
            ],
        },
    )

    status = rust_webui_live_proof._consumer_nat_status("http://127.0.0.1", "key")

    assert status["ready"] is True
    assert status["requiredMappings"] == ["tcp:20019", "udp:20020"]
    assert status["mappingNames"] == ["ed2k_tcp", "kad_udp"]


@pytest.mark.parametrize("health", [204, 503])
def test_mixed_transfer_webui_checks_health_and_limits_credential_to_owned_origin(monkeypatch, health):
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from unittest.mock import Mock

    playwright = Mock()
    browser = playwright.chromium.launch.return_value
    context = browser.new_context.return_value
    context.request.get.return_value.status = health
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "playwright.sync_api",
                        SimpleNamespace(sync_playwright=lambda: nullcontext(playwright)))
    origin = "http://127.0.0.1:5555"
    report = {}
    observer = rust_webui_live_proof.MixedTransferWebUi(
        evidence=report, events=lambda: {"epoch": "private-epoch", "latestEventId": 0, "subscriberCount": 0},
        sampler=None)
    observer.start(origin, "private-key", "100001")
    context.request.get.assert_called_once_with(origin + "/healthz", max_redirects=0)
    blocked = context.route.call_args.args[0]
    assert blocked.search(origin + "/api/v1/events") is None
    assert blocked.search(origin + "1/") and blocked.search("https://other.invalid/")
    if health == 204:
        assert report["ready"] and context.new_page.call_count == 2
        page = context.new_page.return_value
        page.goto.assert_called_with(origin + "/downloads", wait_until="domcontentloaded")
        script = page.add_init_script.call_args.args[0]
        assert script.startswith(f'if (location.origin === "{origin}") sessionStorage.setItem(')
    else:
        context.new_page.assert_not_called()
        assert report["status"] == "failed" and report["failurePhase"] == "startup"
    observer.close()
    context.close.assert_called_once()
    browser.close.assert_called_once()
    assert "private" not in str(report)


@pytest.mark.parametrize(("fault", "phase"), [
    (None, None), ("origin", "startup"), ("subscriber", "startup"), ("capture", "oneVisible"),
    ("zero-size", "oneVisible"), ("http-error", "oneVisible"), ("reads-hidden", "hidden"),
    ("epoch", "resumed"), ("lost-subscription", "twoVisible"), ("terminal", "terminal"),
    ("no-resume", "terminal"), ("cleanup", "cleanup"),
])
def test_mixed_transfer_webui_keeps_bounded_same_job_evidence(monkeypatch, fault, phase):
    import json
    from types import SimpleNamespace

    now = 1.0
    report, samples, closed = {}, [], []
    transitions = [[], []]
    monkeypatch.setattr(rust_webui_live_proof, "time", SimpleNamespace(monotonic=lambda: now))

    def sample(*, force):
        assert force
        samples.append({"cpuSeconds": now / 2, "workingSetBytes": 1000 - len(samples)})

    class Tab:
        def __init__(self, index):
            self.index = index

        def evaluate(self, script, value=None):
            if "visibilitychange" in script:
                assert script.count("dispatchEvent") == 2
                self.visible = not value
                transitions[self.index].append(self.visible)
            elif "getEntriesByType" in script:
                assert value == self.visible
                if fault == "capture":
                    raise RuntimeError("private-capture")
                if not self.visible and not (fault == "reads-hidden" and len(transitions[0]) == 2):
                    return []
                if fault == "no-resume" and len(transitions[0]) == 3:
                    return []
                return [["downloads", 503 if fault == "http-error" else 200, 180],
                        ["downloads", 200, 200], ["snapshot", 200, 0 if fault == "zero-size" else 48]]
            else:
                assert "clearResourceTimings" in script

        def filter(self, *, has_text):
            assert has_text.fullmatch("completed")
            return self

        def wait_for(self, *, state):
            assert state == "visible" and self.visible
            if fault == "terminal":
                raise TimeoutError("private-selector")

    def events():
        stage = len(transitions[0])
        consumers = sum(tab.visible for tab, _ in observer.pages)
        if ((fault == "subscriber" and stage == 0)
                or (fault == "lost-subscription" and stage == 4 and len(samples) == 7)):
            consumers += 1
        return {"subscriberCount": consumers, "latestEventId": int(now),
                "epoch": "private-reset" if fault == "epoch" and stage == 3 else "private-epoch"}

    def close():
        closed.append(True)
        if fault == "cleanup":
            raise RuntimeError("private-context")

    def open_tabs(base_url, key, job_id):
        assert (base_url, key, job_id) == ("http://127.0.0.1:5555", "private-key", "100001")
        observer.resources.callback(close)
        for index in range(2):
            tab = Tab(index)
            observer.pages.append((tab, tab))

    observer = rust_webui_live_proof.MixedTransferWebUi(
        evidence=report, events=events, sampler=SimpleNamespace(samples=samples, maybe_sample=sample))
    monkeypatch.setattr(observer, "_open", open_tabs)
    observer.start("http://127.0.0.1:5555@external" if fault == "origin" else "http://127.0.0.1:5555",
                   "private-key", "100001")
    for index in range(4):
        observer.observe(index + 1)
        now += 13
        observer.observe(index + 1)  # A long idle interval must not complete the window.
        assert len(report["windows"]) <= index
        observer.observe(index + 2)
    observer.finish(now - 0.25)
    observer.close()
    assert closed == ([] if fault in {"subscriber", "origin"} else [True])
    assert not any(secret in json.dumps(report) for secret in ("private", "100001", "127.0.0.1"))
    if phase:
        assert report["status"] == "failed" and report["failurePhase"] == phase
        return
    assert transitions == [[True, False, True, True], [False, False, False, True]]
    assert report["status"] == "passed" and report["epochStable"] and report["ready"]
    assert report["resume"]["reads"]["snapshot"]["responses"] == 1
    assert report["bothCompletedObservedAfterDeliveryMs"] == 250
    assert len(samples) == 8
    for name, visible in (("oneVisible", 1), ("hidden", 0), ("resumed", 1), ("twoVisible", 2)):
        window = report["windows"][name]
        assert window["subscriberCount"] == visible and window["eventIdDelta"] == 13
        assert window["receiverCpuSecondsDelta"] == 6.5 and window["receiverWorkingSetBytesDelta"] == -1
        assert window["payloadBytesDelta"] == 1
        assert sum(tab["downloads"]["responses"] for tab in window["tabs"]) == 2 * visible
        assert sum(tab["downloads"]["decodedBytes"] for tab in window["tabs"]) == 380 * visible


def test_request_recorder_counts_only_same_origin_api_and_static_assets() -> None:
    recorder = rust_webui_live_proof.RequestRecorder("http://192.0.2.10:4731/")

    recorder.record_url("http://192.0.2.10:4731/api/v1/snapshot?limit=500")
    recorder.record_url("http://192.0.2.10:4731/api/v1/logs?limit=300")
    recorder.record_url("http://192.0.2.10:4731/api/v1/downloads/12/sources")
    recorder.record_url("http://192.0.2.10:4731/assets/index-test.js")
    recorder.record_url("http://example.invalid/api/v1/snapshot?limit=500")

    assert recorder.snapshot()["apiCounts"] == {
        "logs?limit=300": 1,
        "snapshot?limit=500": 1,
        "downloads/{id}/sources": 1,
    }
    assert recorder.snapshot()["staticAssets"] == {"/assets/index-test.js": 1}


_WEBUI_ORIGIN = "http://127.0.0.1:1234"


def _fail_event_stream(*, source=_WEBUI_ORIGIN + "/network", destination=_WEBUI_ORIGIN + "/kad",
                       url=_WEBUI_ORIGIN + "/api/v1/events", method="GET", resource_type="fetch",
                       status=200, content_type="text/event-stream", failure="net::ERR_ABORTED",
                       subframe=False, lifecycle="open"):
    from types import SimpleNamespace
    from unittest.mock import Mock

    listeners = {}
    page = SimpleNamespace(main_frame=Mock(url=source), on=listeners.__setitem__)
    diagnostics = {"console_errors": [], "page_errors": [], "request_failures": []}
    expected = rust_webui_live_proof.install_browser_diagnostics(page, diagnostics, origin=_WEBUI_ORIGIN)
    frame = Mock(url=source) if subframe else page.main_frame

    def new_request():
        return Mock(frame=frame, method=method, resource_type=resource_type, url=url, failure=None)

    request = new_request()
    if lifecycle != "no-response":
        listeners["response"](SimpleNamespace(request=request, status=status, headers={"content-type": content_type}))
    if lifecycle == "finished":
        listeners["requestfinished"](request)
    page.main_frame.url = destination
    failed = new_request() if lifecycle == "different-request" else request
    failed.failure = failure
    listeners["requestfailed"](failed)
    return diagnostics, expected


@pytest.mark.parametrize("view", ["/", "/network", "/downloads", "/diagnostics"])
@pytest.mark.parametrize("content_type", ["text/event-stream", "text/event-stream; charset=utf-8"])
def test_browser_counts_event_stream_teardown_by_subscribing_view(view, content_type):
    diagnostics, expected = _fail_event_stream(
        source=_WEBUI_ORIGIN + view + "?q=synthetic-private", content_type=content_type)
    assert expected == {view: 1}
    rust_webui_live_proof.assert_no_browser_diagnostics(diagnostics)


@pytest.mark.parametrize(("source", "destination", "label"), [
    ("/diagnostics", "/downloads", "/diagnostics"),
    ("/downloads/123456", "/diagnostics", "/downloads"),
])
def test_browser_counts_stream_owner_change_without_retaining_ids(source, destination, label):
    diagnostics, expected = _fail_event_stream(
        source=_WEBUI_ORIGIN + source, destination=_WEBUI_ORIGIN + destination)
    assert expected == {label: 1}
    rust_webui_live_proof.assert_no_browser_diagnostics(diagnostics)


@pytest.mark.parametrize("change", [
    {"destination": _WEBUI_ORIGIN + "/network"},
    {"destination": _WEBUI_ORIGIN + "/downloads"},
    {"destination": "http://127.0.0.1:4321/kad"},
    {"source": _WEBUI_ORIGIN + "/searches"},
    {"source": "http://127.0.0.1:4321/network"},
    {"subframe": True},
    {"lifecycle": "no-response"},
    {"lifecycle": "different-request"},
    {"lifecycle": "finished"},
    {"method": "POST"},
    {"resource_type": "xhr"},
    {"url": "http://127.0.0.1:4321/api/v1/events"},
    {"url": _WEBUI_ORIGIN + "/api/v1/events/other"},
    {"url": _WEBUI_ORIGIN + "/api/v1/events?q=synthetic-private"},
    {"status": 204},
    {"content_type": "text/event-stream-invalid"},
    {"failure": "net::ERR_CONNECTION_RESET"},
])
def test_browser_blocks_unverified_event_stream_failures(change):
    diagnostics, expected = _fail_event_stream(**change)
    assert not expected
    assert len(diagnostics["request_failures"]) == 1
    with pytest.raises(RuntimeError, match="request_failures") as error:
        rust_webui_live_proof.assert_no_browser_diagnostics(diagnostics)
    assert "synthetic-private" not in str(error.value)


@pytest.mark.parametrize("meta", [
    {"apiVersion": "v1", "hasMore": False},
    {"apiVersion": "v1", "hasMore": True, "nextCursor": "next"},
    {"apiVersion": "v1", "hasMore": False, "nextCursor": "next"},
])
def test_webui_download_inventory_requires_a_complete_native_page(monkeypatch, meta):
    monkeypatch.setattr(rust_webui_live_proof, "api_document", lambda *_args: {"data": [], "meta": meta})
    with pytest.raises(RuntimeError, match="complete bounded download page"):
        rust_webui_live_proof._download_rows("http://127.0.0.1:1234", "key")


def test_steady_request_load_allows_snapshot_and_bounded_download_preview() -> None:
    check = rust_webui_live_proof.steady_request_load_check(
        {
            "snapshot?limit=500": 6,
            "downloads?view=all&limit=12": 6,
            "app": 1,
            "capabilities": 1,
        }
    )

    assert check == {"ok": True, "repeatedSecondaryEndpoints": {}}


def test_steady_request_load_rejects_broad_secondary_polling() -> None:
    check = rust_webui_live_proof.steady_request_load_check(
        {
            "snapshot?limit=500": 6,
            "logs?limit=300": 6,
            "library/files?limit=200": 6,
            "uploads": 6,
            "downloads?view=all&limit=200": 6,
            "downloads?view=all&limit=12&cursor=sample": 6,
        }
    )

    assert check == {
        "ok": False,
        "repeatedSecondaryEndpoints": {
            "logs?limit=300": 6,
            "library/files?limit=200": 6,
            "uploads": 6,
            "downloads?view=all&limit=200": 6,
            "downloads?view=all&limit=12&cursor=sample": 6,
        },
    }


def test_transfer_workflow_check_requires_completed_full_progress_row() -> None:
    check = rust_webui_live_proof.transfer_workflow_check_from_cells(
        [
            {"state": "downloading", "progress": "38.3%"},
            {"state": "completed", "progress": "100.0%"},
        ],
        False,
    )

    assert check == {
        "ok": True,
        "rowCount": 2,
        "activeProgressRowCount": 1,
        "completedRowCount": 1,
        "completedFullProgressRowCount": 1,
        "emptyVisible": False,
    }


def test_transfer_workflow_check_rejects_fraction_rendered_as_percent() -> None:
    check = rust_webui_live_proof.transfer_workflow_check_from_cells(
        [{"state": "completed", "progress": "1.0%"}],
        False,
    )

    assert check == {
        "ok": False,
        "rowCount": 1,
        "activeProgressRowCount": 0,
        "completedRowCount": 1,
        "completedFullProgressRowCount": 0,
        "emptyVisible": False,
    }


def test_transfer_workflow_check_accepts_visible_download_progress() -> None:
    check = rust_webui_live_proof.transfer_workflow_check_from_cells(
        [
            {"state": "downloading", "progress": "0.0%"},
            {"state": "downloading", "progress": "94.9%"},
        ],
        False,
    )

    assert check == {
        "ok": True,
        "rowCount": 2,
        "activeProgressRowCount": 1,
        "completedRowCount": 0,
        "completedFullProgressRowCount": 0,
        "emptyVisible": False,
    }


def test_browser_performance_check_accepts_low_idle_main_thread_work() -> None:
    before = rust_webui_live_proof.performance_metric_map(
        {
            "metrics": [
                {"name": "TaskDuration", "value": 10.0},
                {"name": "ScriptDuration", "value": 2.0},
                {"name": "JSHeapUsedSize", "value": 1000},
            ]
        }
    )
    after = rust_webui_live_proof.performance_metric_map(
        {
            "metrics": [
                {"name": "TaskDuration", "value": 10.5},
                {"name": "ScriptDuration", "value": 2.1},
                {"name": "JSHeapUsedSize", "value": 1200},
            ]
        }
    )

    check = rust_webui_live_proof.browser_performance_check(
        before,
        after,
        elapsed_seconds=10.0,
        max_main_thread_busy_ratio=0.25,
    )

    assert check == {
        "ok": True,
        "missing": [],
        "elapsedSeconds": 10.0,
        "maxMainThreadBusyRatio": 0.25,
        "mainThreadBusyRatio": 0.05,
        "durationDeltas": {
            "TaskDuration": 0.5,
            "ScriptDuration": 0.1,
        },
        "absoluteAfter": {"JSHeapUsedSize": 1200},
    }


def test_browser_performance_check_rejects_busy_idle_main_thread() -> None:
    check = rust_webui_live_proof.browser_performance_check(
        {"TaskDuration": 10.0},
        {"TaskDuration": 14.0},
        elapsed_seconds=10.0,
        max_main_thread_busy_ratio=0.25,
    )

    assert check["ok"] is False
    assert check["mainThreadBusyRatio"] == 0.4


def test_browser_performance_check_requires_task_duration() -> None:
    check = rust_webui_live_proof.browser_performance_check(
        {},
        {},
        elapsed_seconds=10.0,
        max_main_thread_busy_ratio=0.25,
    )

    assert check["ok"] is False
    assert check["missing"] == ["TaskDuration"]


def test_parser_defaults_to_persisted_rust_webui() -> None:
    args = rust_webui_live_proof.build_parser().parse_args([])

    assert args.api_key == "converged-soak"
    assert args.max_main_thread_busy_ratio == 0.25
    assert args.navigation_only is False
    assert args.verify_stale_key_recovery is False
    assert str(args.report_path).endswith("reports\\rust-webui-live-proof\\rust-webui-live-proof.latest.json")


def test_parser_can_limit_live_proof_to_navigation() -> None:
    args = rust_webui_live_proof.build_parser().parse_args(["--navigation-only"])

    assert args.navigation_only is True


def test_parser_can_verify_stale_key_recovery() -> None:
    args = rust_webui_live_proof.build_parser().parse_args(["--verify-stale-key-recovery"])

    assert args.verify_stale_key_recovery is True


def test_profile_settings_api_key_reads_generated_secret(tmp_path) -> None:
    settings = tmp_path / "emulebb-rust-settings.toml"
    settings.write_text('[rest]\napi_key = "generated-key"\n', encoding="utf-8")

    assert rust_webui_live_proof.profile_settings_api_key(settings) == "generated-key"


def test_profile_settings_api_key_requires_a_string(tmp_path) -> None:
    settings = tmp_path / "emulebb-rust-settings.toml"
    settings.write_text('[rest]\napi_key = 42\n', encoding="utf-8")
    with pytest.raises(RuntimeError, match="REST API key is missing"):
        rust_webui_live_proof.profile_settings_api_key(settings)


@pytest.fixture
def native_settings_form():
    values = {"enabled": True, "limit": 123, "path": "sample", "list": ["one", "two"], "optional": None}
    fields = [{"key": "sample." + key} for key in values]
    snapshot = {"meta": {"settingsRevision": "9007199254740993"}, "data": {"saved": {"sample": {
        key: {"mode": "default" if key == "enabled" else "custom", "value": value}
        for key, value in values.items()}}}}
    rows = [{"key": "sample." + key, "default": key == "enabled", "unset": value is None,
             "text": "" if value is None else "\n".join(value) if isinstance(value, list)
             else str(value).lower() if isinstance(value, bool) else str(value)} for key, value in values.items()]
    return {"fields": fields}, snapshot, rows


def test_native_settings_form_requires_all_emitted_fields_and_saved_modes(native_settings_form):
    surface, snapshot, rows = native_settings_form
    assert rust_webui_live_proof._settings_form_check(surface, snapshot, list(reversed(rows))) == {
        "ok": True, "fieldCount": 5, "defaultCount": 1}


@pytest.mark.parametrize("fault", ["missing", "duplicate", "unexpected", "mode", "value", "null", "revision"])
def test_native_settings_form_rejects_incomplete_or_incorrect_rendering(native_settings_form, fault):
    surface, snapshot, rows = native_settings_form
    if fault == "missing":
        rows.pop()
    elif fault == "duplicate":
        rows.append(dict(rows[0]))
    elif fault == "unexpected":
        rows[0]["key"] = "sample.other"
    elif fault == "mode":
        rows[0]["default"] = False
    elif fault == "value":
        rows[1]["text"] = "124"
    elif fault == "null":
        rows[-1]["unset"] = False
    else:
        snapshot["meta"]["settingsRevision"] = 123
    with pytest.raises(RuntimeError):
        rust_webui_live_proof._settings_form_check(surface, snapshot, rows)


@pytest.mark.parametrize("fault", [None, "conflict", "duplicate", "wrong_body", "unchanged_revision"])
def test_native_settings_save_requires_one_confirmed_owned_write(fault):
    from types import SimpleNamespace

    body = {"expectedRevision": "9007199254740993", "reset": ["sample.limit"]}
    writes = []
    response = SimpleNamespace(status=409 if fault == "conflict" else 200,
                               request=SimpleNamespace(method="PATCH"),
                               url="http://127.0.0.1/api/v1/settings",
                               json=lambda: {"meta": {"settingsRevision": "9007199254740993"
                                             if fault == "unchanged_revision" else "9007199254740994"}})

    class Observed:
        value = response

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Page:
        listener = None

        def on(self, event, callback):
            assert event == "request"
            self.listener = callback

        def remove_listener(self, event, callback):
            assert event == "request" and self.listener == callback
            self.listener = None

        def expect_response(self, predicate, *, timeout):
            assert predicate(response) and timeout == 1000
            return Observed()

        def get_by_role(self, role, *, name, exact):
            assert (role, name, exact) == ("button", "Save", True)
            return self

        def click(self):
            writes.append("click")
            request = SimpleNamespace(method="PATCH", url=response.url,
                                      post_data_json={} if fault == "wrong_body" else body)
            self.listener(request)
            if fault == "duplicate":
                self.listener(request)

    page = Page()
    if fault is None:
        assert rust_webui_live_proof._save_settings_form(page, body, 1) == response.json()
    else:
        with pytest.raises(RuntimeError):
            rust_webui_live_proof._save_settings_form(page, body, 1)
    assert writes == ["click"]
    assert page.listener is None


@pytest.mark.parametrize("mode", ["default", "custom"])
@pytest.mark.parametrize("fault", [None, "saved", "live", "both", "mode", "boolean"])
def test_settings_form_restores_the_original_upload_limit(monkeypatch, mode, fault):
    from unittest.mock import Mock

    def snapshot(revision, choice, value, effective):
        return {"meta": {"settingsRevision": str(revision)}, "data": {
            "saved": {"transfers": {"uploadLimitBytesPerSecond": {"mode": choice, "value": value}}},
            "effective": {"transfers": {"uploadLimitBytesPerSecond": effective}}}}

    original = 0 if mode == "default" else 2048
    surface = {"fields": [{"key": "transfers.uploadLimitBytesPerSecond", "application": "live",
                           "defaultValue": 0, "rule": {"kind": "integer", "step": 1024, "min": 0, "max": 8192}}]}
    before = snapshot(7, mode, original, original)
    changed = snapshot(8, "custom", original + 1024, original + 1024)
    saved = False if fault == "boolean" else 1024 if fault in {"saved", "both"} else original
    live = 1024 if fault in {"live", "both"} else original
    restored = snapshot(9, ("custom" if mode == "default" else "default") if fault == "mode" else mode, saved, live)
    save = Mock(side_effect=[changed, restored])
    monkeypatch.setattr(rust_webui_live_proof, "_read_settings_form", Mock(return_value=(surface, before, {})))
    monkeypatch.setattr(rust_webui_live_proof, "_wait_for_settings_form", Mock())
    monkeypatch.setattr(rust_webui_live_proof, "_settings_editor", Mock())
    monkeypatch.setattr(rust_webui_live_proof, "_save_settings_form", save)

    def check():
        return rust_webui_live_proof._verify_settings_form(
            Mock(), base_url="http://127.0.0.1", api_key="test", timeout_seconds=1, verify_edits=True)

    if fault:
        with pytest.raises(RuntimeError, match="restore"):
            check()
    else:
        assert check()["restored"] is True
    assert [call.args[1]["expectedRevision"] for call in save.call_args_list] == ["7", "8"]


@pytest.fixture
def browser_network_settings(monkeypatch):
    snapshot = {"meta": {"settingsRevision": "17"}, "data": {
        "saved": {"network": {"autoConnect": {"mode": "default", "value": True}, "nat": {
            "enabled": {"mode": "default", "value": True},
            "requireInitialMapping": {"mode": "default", "value": False}}}},
        "effective": {"network": {"autoConnect": True, "nat": {"enabled": True, "requireInitialMapping": False}}},
        "application": {"pendingRestart": [], "failed": []}}}
    monkeypatch.setattr(rust_webui_live_proof, "_read_settings_form", lambda *args, **kwargs: ({}, snapshot, {}))
    monkeypatch.setattr(rust_webui_live_proof, "_wait_for_settings_form", lambda *args: {"ok": True})
    return snapshot


@pytest.mark.parametrize("fault", [None, "custom", "pending", "failure", "effective"])
def test_zero_configuration_checks_saved_defaults_and_running_state(browser_network_settings, fault):
    snapshot = browser_network_settings
    if fault == "custom":
        snapshot["data"]["saved"]["network"]["autoConnect"]["mode"] = "custom"
    elif fault == "pending":
        snapshot["data"]["application"]["pendingRestart"] = ["network.autoConnect"]
    elif fault == "failure":
        snapshot["data"]["application"]["failed"] = [{"key": "network.autoConnect"}]
    elif fault == "effective":
        snapshot["data"]["effective"]["network"]["autoConnect"] = False
    if fault:
        with pytest.raises(RuntimeError):
            rust_webui_live_proof._assert_zero_configuration_defaults(None, base_url="local", api_key="key", timeout_seconds=1)
    else:
        assert rust_webui_live_proof._assert_zero_configuration_defaults(
            None, base_url="local", api_key="key", timeout_seconds=1) == {
                "autoConnect": True, "upnpEnabled": True, "requireInitialMapping": False,
                "verifiedThroughRenderedWebui": True}


@pytest.mark.parametrize("changed", [(), ("enabled",), ("enabled", "requireInitialMapping")])
@pytest.mark.parametrize("outcome", ["applied", "restart", "failure", "uncertain"])
def test_nat_form_saves_only_changed_values_once_and_reports_application(
        monkeypatch, browser_network_settings, changed, outcome):
    snapshot = browser_network_settings
    for name in changed:
        leaf = snapshot["data"]["saved"]["network"]["nat"][name]
        leaf.update(mode="custom", value=not leaf["value"])
    if outcome == "restart":
        snapshot["data"]["application"]["pendingRestart"] = ["network.nat.enabled"]
    elif outcome == "failure":
        snapshot["data"]["application"]["failed"] = [{"key": "network.nat.enabled"}]
    controls, writes = [], []

    class Editor:
        def __init__(self, key):
            self.key = key

        def locator(self, selector):
            return self

        @property
        def last(self):
            return self

        def uncheck(self):
            controls.append((self.key, "custom"))

        def set_checked(self, value):
            controls.append((self.key, value))

    def save(_page, body, timeout):
        writes.append(body)
        if outcome == "uncertain":
            raise RuntimeError("unconfirmed response")
        for name, value in body["set"]["network"]["nat"].items():
            snapshot["data"]["saved"]["network"]["nat"][name] = {"mode": "default", "value": value}
        return snapshot

    monkeypatch.setattr(rust_webui_live_proof, "_settings_editor", lambda page, key: Editor(key))
    monkeypatch.setattr(rust_webui_live_proof, "_save_settings_form", save)
    if outcome == "failure" or (outcome == "uncertain" and changed):
        with pytest.raises(RuntimeError):
            rust_webui_live_proof._configure_best_effort_upnp(None, base_url="local", api_key="key", timeout_seconds=1)
    else:
        assert rust_webui_live_proof._configure_best_effort_upnp(
            None, base_url="local", api_key="key", timeout_seconds=1) == {
                "enabled": True, "requireInitialMapping": False,
                "restartRequired": outcome == "restart", "writes": int(bool(changed)),
                "configuredThroughRenderedWebui": True}
    assert len(writes) == int(bool(changed))
    assert len(controls) == 2 * len(changed)
    if changed:
        assert writes == [{"expectedRevision": "17", "set": {"network": {"nat": {
            name: name == "enabled" for name in changed}}}}]


def test_sanitize_report_text_applies_runtime_redactions() -> None:
    text = rust_webui_live_proof.sanitize_report_text(
        "linux private.iso ABCDEF0123456789ABCDEF0123456789 C:\\profile\\file",
        ("linux", "private.iso"),
    )

    assert text == "{redacted} {redacted} {hash} {path}"


@pytest.mark.parametrize("counts", [{}, {"totalEntries": 1, "publishedEntries": 0},
    {"totalEntries": 0, "publishedEntries": 1}, {"totalEntries": False, "publishedEntries": 0}])
def test_sharing_publication_proof_requires_a_known_empty_baseline(counts):
    with pytest.raises(RuntimeError, match="empty baseline"):
        rust_webui_live_proof._require_empty_ed2k_catalog(counts)


@pytest.mark.parametrize("success", [0, 1_800_000_000])
def test_fresh_catalog_publication_is_proven_without_a_later_clock_tick(success):
    baseline = {"totalEntries": 0, "publishedEntries": 0, "lastSuccessAt": success}
    rust_webui_live_proof._require_empty_ed2k_catalog(baseline)
    current = {"totalEntries": 3, "publishedEntries": 3, "pendingEntries": 0,
               "lastError": None, "lastSuccessAt": success}
    assert rust_webui_live_proof._ed2k_fixture_published(current, 3)


@pytest.mark.parametrize("changes", [{"totalEntries": 4}, {"publishedEntries": 2},
    {"pendingEntries": 1}, {"lastSuccessAt": None}, {"lastSuccessAt": True},
    {"lastError": "synthetic failure"}])
def test_catalog_publication_requires_complete_successful_fixture_outcomes(changes):
    current = {"totalEntries": 3, "publishedEntries": 3, "pendingEntries": 0,
               "lastError": None, "lastSuccessAt": 10, **changes}
    assert not rust_webui_live_proof._ed2k_fixture_published(current, 3)
