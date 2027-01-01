"""Touch-browser qualification for the disposable Stable package seeder only."""

from __future__ import annotations

import re
from contextlib import closing
from itertools import product

from . import rust_webui_live_proof as webui
from .scripted_actions import _md4_digest

_ENGINES = ("chromium", "webkit")
_WIDTHS = (320, 390)
_CASES = tuple(product(_ENGINES, _WIDTHS))
_CHECKS = ("administration", "settingsRestored", "sessionInterrupted", "cleanup")
_TIMEOUT_MS = 30_000


class MobileProofFailure(RuntimeError):
    """Keep browser values, exception text and host details out of package receipts."""

    def __init__(self, phase: str, engine: str | None = None, width: int | None = None):
        super().__init__(f"Packaged mobile WebUI proof failed at {phase}")
        self.package_smoke_diagnostics = {"phase": "webui-mobile", "browserPhase": phase}
        if engine in _ENGINES:
            self.package_smoke_diagnostics["engine"] = engine
        if width in _WIDTHS:
            self.package_smoke_diagnostics["width"] = width


def require_mobile_evidence(proof: object) -> None:
    """The public receipt has a closed shape. Never forward arbitrary browser data."""
    if (not isinstance(proof, dict) or set(proof) != {"status", "cases"} or proof["status"] != "passed"
            or not isinstance(proof["cases"], list) or len(proof["cases"]) != len(_CASES)):
        raise MobileProofFailure("evidence")
    missing = set(_CASES)
    for case in proof["cases"]:
        if (not isinstance(case, dict) or set(case) != {"engine", "width", *_CHECKS}
                or not isinstance(case["engine"], str) or type(case["width"]) is not int
                or (case["engine"], case["width"]) not in missing
                or any(case[key] is not True for key in _CHECKS)):
            raise MobileProofFailure("evidence")
        missing.remove((case["engine"], case["width"]))


def require_mobile_browsers() -> None:
    """Catch absent engines and missing OS dependencies before either daemon starts."""
    engine = None
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            for engine in _ENGINES:
                getattr(playwright, engine).launch(headless=True).close()
    except Exception:
        raise MobileProofFailure("browser-preflight", engine) from None


def _fixtures(engine: str, width: int) -> tuple[list[str], str]:
    # Removal can retain history. Use different real one-byte hashes across all contexts.
    start = 4 * _CASES.index((engine, width))
    hashes = [_md4_digest(bytes([n])).hex() for n in range(start, start + 4)]
    return [f"ed2k://|file|Mobile-{start + i}.bin|1|{digest}|/" for i, digest in enumerate(hashes)], hashes[0]


class _Routes:
    """Permit same-origin reads, two settings edits and a single real stopped create."""

    def __init__(self, base_url: str, links: list[str]):
        self.base_url = base_url
        self.expected = [webui.stopped_link_request(link) for link in links[:2]]
        self.posts = []
        self.settings: dict | None = None
        self.edits = 0
        self.submit = False
        self.blocked = False

    def save_settings(self, page, expected: dict, timeout_seconds: float) -> dict:
        """Arm one revisioned PATCH only for the duration of its Save action."""
        if self.settings is not None or self.edits >= 2 or self.blocked:
            raise RuntimeError("Unexpected phone settings write")
        self.settings = expected
        try:
            result = webui._save_settings_form(page, expected, timeout_seconds)
            if self.settings is not None or self.blocked:
                raise RuntimeError("Phone settings write was missing or blocked")
            return result
        finally:
            self.settings = None

    def intercept(self, route) -> None:
        request = route.request
        if request.method == "GET" and request.url.startswith(self.base_url + "/"):
            route.continue_()
            return
        if (not self.blocked and self.settings is not None and request.method == "PATCH"
                and request.url == self.base_url + "/api/v1/settings"
                and webui._matches_settings_request(request, self.settings)):
            self.settings = None
            self.edits += 1
            route.continue_()
            return
        if (not self.blocked and self.submit and len(self.posts) < 2 and request.method == "POST"
                and request.url == self.base_url + "/api/v1/downloads"):
            try:
                body = request.post_data_json
            except Exception:
                # Do not let the event callback log malformed request data.
                body = None
            if body == self.expected[len(self.posts)] and body["redownload"] is False:
                self.posts.append(body)
                if len(self.posts) == 1:
                    route.continue_()
                else:
                    route.fulfill(status=401, json={"error": {"code": "unauthorized", "message": "Session expired"}})
                return
        self.blocked = True
        route.abort()


def _navigate(page, label: str, *, timeout_ms: int = _TIMEOUT_MS) -> None:
    nav = page.get_by_role("navigation", name="Phone views", exact=True)
    if label != "Downloads":
        nav.get_by_role("button", name="More", exact=True).tap(timeout=timeout_ms)
        nav = page.get_by_role("navigation", name="More views", exact=True)
    nav.get_by_role("link", name=label, exact=True).tap(timeout=timeout_ms)
    if label != "Downloads":
        nav.wait_for(state="hidden", timeout=timeout_ms)


def _administration(page, routes: _Routes, api_key: str, progress: dict) -> None:
    for label, endpoint in (("Network", "settings/surface"), ("Servers", "servers"), ("Kad", "kad/nodes"),
                            ("Categories", "categories"), ("Friends", "friends"), ("Logs", "logs"),
                            ("Diagnostics", "diagnostics")):
        progress["phase"] = label.lower()
        if label == "Friends":
            _navigate(page, "Peers")
            page.get_by_role("heading", name="Known Clients", exact=True).wait_for()
        url = f"{routes.base_url}/api/v1/{endpoint}"
        with page.expect_response(lambda r: r.request.method == "GET" and r.url.partition("?")[0] == url) as observed:
            if label == "Friends":
                page.get_by_role("button", name="Friends", exact=True).tap()
            else:
                _navigate(page, label)
        if observed.value.status != 200 or "data" not in observed.value.json():
            raise RuntimeError("Authenticated phone read failed")
        heading = "Network Health" if label == "Network" else label
        page.get_by_role("heading", name=heading, exact=True).wait_for()
        page.wait_for_function("document.documentElement.scrollWidth <= window.innerWidth + 1")
    progress["phase"] = "settings"
    result = webui._verify_settings_form(page, base_url=routes.base_url, api_key=api_key,
                                         timeout_seconds=_TIMEOUT_MS / 1000, verify_edits=True,
                                         navigate=_navigate, save=routes.save_settings)
    if (result.get("ok") is not True or result.get("restored") is not True
            or result.get("writes") != 2 or routes.edits != 2 or routes.blocked):
        raise RuntimeError("Phone settings verification failed")


def _owned_job(rows: list[dict], download_id: str, file_hash: str) -> bool:
    return (len(rows) == 1 and rows[0].get("id") == download_id and rows[0].get("hash", "").lower() == file_hash
            and type(rows[0].get("sizeBytes")) is int and rows[0]["sizeBytes"] == 1
            and rows[0].get("intent") == "stopped" and rows[0].get("category", ...) is None)


def _interruption(page, routes: _Routes, api_key: str, links: list[str], file_hash: str, progress: dict) -> None:
    base_url = routes.base_url

    def rows():
        return webui._download_rows(base_url, api_key)

    def require_single_create():
        if routes.blocked or routes.posts != routes.expected or not _owned_job(rows(), download_id, file_hash):
            raise RuntimeError("Interrupted submission changed the queue unexpectedly")

    progress["phase"] = "downloads"
    _navigate(page, "Downloads")
    show_form = page.get_by_role("button", name="Add eD2K links", exact=True)
    show_form.tap()
    field = page.get_by_label("eD2K links", exact=True)
    field.fill("\n".join(links))
    page.get_by_label("Stopped", exact=True).check()
    if rows() or routes.blocked:
        raise RuntimeError("Expected an untouched queue before confirmation")

    progress["phase"] = "create"
    with page.expect_response(lambda r: r.request.method == "POST"
                              and r.url == base_url + "/api/v1/downloads") as created:
        routes.submit = True
        page.get_by_role("button", name="Add links", exact=True).tap()
    download_id = webui.confirmed_stopped_link(created.value, routes.posts[:1], links[0], file_hash, 1)
    try:
        progress["phase"] = "session-interruption"
        page.get_by_role("heading", name="Connect to the local daemon", exact=True).wait_for()
        routes.submit = False
        page.get_by_text("check link 2 of 4 in Downloads").wait_for()
        page.get_by_text("Links 3–4 were not attempted").wait_for()
        if (page.evaluate(webui.browser_api_key_read_script()) is not None
                or page.get_by_placeholder("X-API-Key").input_value() or field.count()):
            raise RuntimeError("Sign-out retained the credential or private form")
        require_single_create()
        webui.submit_api_key(page, api_key, timeout_ms=_TIMEOUT_MS, progress=progress)
        progress["phase"] = "no-replay"
        # Wait for a fresh, authenticated Downloads read before testing the new form.
        name = links[0].split("|", 3)[2]
        page.get_by_role("button", name=f"Actions for {name}", exact=True).wait_for()
        show_form.tap()
        field.wait_for()
        if field.input_value():
            raise RuntimeError("Reauthentication restored a private draft")
        require_single_create()
    finally:
        routes.submit = False
        prior = progress["phase"]
        progress["phase"] = "cleanup"
        # A matching ID alone does not authorize deleting a job.
        if not _owned_job(rows(), download_id, file_hash):
            raise RuntimeError("Phone proof lost ownership of the stopped job")
        webui.remove_confirmed_download(base_url, api_key, download_id)
        if rows():
            raise RuntimeError("Phone proof did not restore the empty queue")
        progress["phase"] = prior


def _require_phone_input(page, width: int) -> None:
    """Verify a real touch on the empty field before submitting any credentials."""
    # Windows WebKit reports zero maxTouchPoints even when it delivers touch input.
    field = page.get_by_placeholder("X-API-Key")
    probe = field.evaluate_handle("""field => {
        const sample = {width: window.innerWidth, pointer: false, touch: false};
        field.addEventListener("pointerdown", event => {
            sample.pointer = event.isTrusted && event.pointerType === "touch";
        }, {once: true});
        field.addEventListener("touchstart", event => {
            sample.touch = event.isTrusted && event.touches.length === 1;
        }, {once: true, passive: true});
        return sample;
    }""")
    try:
        field.tap(timeout=_TIMEOUT_MS)
        sample = probe.json_value()
    finally:
        probe.dispose()
    if (not isinstance(sample, dict) or sample.get("width") != width
            or sample.get("pointer") is not True or sample.get("touch") is not True):
        raise RuntimeError("Phone viewport or trusted touch unavailable")


def _exercise(browser, engine: str, width: int, base_url: str, api_key: str, progress: dict) -> dict:
    progress["phase"] = "baseline"
    if webui._download_rows(base_url, api_key):
        raise RuntimeError("Phone proof requires an empty seeder")
    links, file_hash = _fixtures(engine, width)
    routes = _Routes(base_url, links)
    progress["phase"] = "browser-context"
    with closing(browser.new_context(viewport={"width": width, "height": 844}, is_mobile=True,
                                     has_touch=True, service_workers="block")) as context:
        context.route("**/*", routes.intercept)
        page = context.new_page()
        page.set_default_timeout(_TIMEOUT_MS)
        progress["phase"] = "sign-in"
        page.goto(base_url + "/downloads", wait_until="domcontentloaded")
        page.get_by_role("heading", name="Connect to the local daemon", exact=True).wait_for()
        progress["phase"] = "phone-input"
        _require_phone_input(page, width)
        webui.submit_api_key(page, api_key, timeout_ms=_TIMEOUT_MS, progress=progress)
        _administration(page, routes, api_key, progress)
        _interruption(page, routes, api_key, links, file_hash, progress)
        progress["phase"] = "cleanup"
    if routes.blocked:
        raise RuntimeError("Phone proof blocked an unexpected request")
    return {"engine": engine, "width": width, **dict.fromkeys(_CHECKS, True)}


def run_mobile_proof(*, base_url: str, api_key: str, identity: dict) -> dict:
    """Run before either peer connects. Return only fixed qualification facts."""
    progress = {"phase": "identity"}
    engine = width = None
    try:
        if (not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", base_url)
                or int(base_url.rsplit(":", 1)[1]) > 65535 or identity.get("channel") != "stable"
                or identity.get("build") != "release" or not identity.get("sourceRevision")):
            raise RuntimeError("Expected a loopback Stable package")
        app = webui.api_data(base_url, "app", api_key)
        if any(app.get(key) != value for key, value in identity.items()):
            raise RuntimeError("Phone proof package identity differs")
        progress["phase"] = "browser-launch"
        from playwright.sync_api import sync_playwright

        cases = []
        with sync_playwright() as playwright:
            for engine in _ENGINES:
                width = None
                progress["phase"] = "browser-launch"
                with closing(getattr(playwright, engine).launch(headless=True)) as browser:
                    for width in _WIDTHS:
                        cases.append(_exercise(browser, engine, width, base_url, api_key, progress))
        proof = {"status": "passed", "cases": cases}
        progress["phase"] = "evidence"
        require_mobile_evidence(proof)
        return proof
    except Exception:
        raise MobileProofFailure(progress["phase"], engine, width) from None
