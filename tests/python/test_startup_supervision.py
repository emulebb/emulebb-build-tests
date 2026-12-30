"""Startup supervision controls without process, socket or Docker access."""

from types import SimpleNamespace

import pytest

from emule_test_harness import startup_supervision as startup


@pytest.mark.parametrize("reason", startup.ERRORS)
def test_exit_one_alone_never_identifies_a_startup_failure(tmp_path, monkeypatch, reason):
    outcome = SimpleNamespace(returncode=1, stderr=startup.ERRORS[reason])
    monkeypatch.setattr(startup.subprocess, "run", lambda *a, **kw: outcome)
    report = {"rejected": []}

    def attempt():
        startup._reject("daemon", tmp_path, "secret-test", reason, report)

    attempt()
    assert report["rejected"][0]["reason"] == reason
    outcome.returncode = 0
    with pytest.raises(RuntimeError, match="Missing"):
        attempt()
    outcome.returncode, outcome.stderr = 1, b"Error"
    with pytest.raises(RuntimeError, match="Missing"):
        attempt()
    outcome.stderr = startup.ERRORS[reason] + b"secret-test"
    with pytest.raises(RuntimeError, match="exposed"):
        attempt()
    assert "secret-test" not in str(report) and len(report["rejected"]) == 1


def test_busy_listener_requires_the_specific_configured_port_and_no_route_retry():
    events = []
    smoke = SimpleNamespace(shutdown_events=lambda _: events)
    assert startup._bind_events(smoke, None, 4040) is None
    failure = {"message": startup.FAILURE,
               "error": "failed to initialize Kad runtime for ED2K listener: UDP port 4040: address in use"}
    events.append(failure)
    assert startup._bind_events(smoke, None, 4040) == {"automaticFailureEvents": 1, "automaticRetryWaits": 0}
    with pytest.raises(RuntimeError, match="busy UDP listener"):
        startup._bind_events(smoke, None, 404)
    for extra in (failure, {"message": startup.WAIT_RETRY}):
        events[:] = [failure, extra]
        with pytest.raises(RuntimeError, match="Unexpected automatic"):
            startup._bind_events(smoke, None, 4040)


@pytest.mark.parametrize("fault", [None, "running", "endpoints", "source", "readiness"])
def test_udp_observations_require_stopped_fixed_listeners(monkeypatch, fault):
    rows = {"readiness": "stopped", "forwardedPort": {"source": "configured"}, "endpoints": []}
    if fault == "endpoints":
        rows["endpoints"] = [{"role": "kad_udp"}]
    if fault == "source":
        rows["forwardedPort"]["source"] = "leaseFile"
    if fault == "readiness":
        rows["readiness"] = "waiting_for_binding"

    def request(url, method, path, key, **kwargs):
        assert method == "GET"
        return {"diagnostics": rows} if path.endswith("/network") else {"running": fault == "running"}

    def poll(probe, **kwargs):
        assert probe() is None
        return probe()

    monkeypatch.setattr(startup, "request_json", request)
    monkeypatch.setattr(startup, "wait_for", poll)
    clock = iter((1, 2, 4))
    monkeypatch.setattr(startup, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    if fault:
        with pytest.raises(RuntimeError, match="stopped network"):
            startup._observe_stopped("local", "key", 3)
    else:
        assert startup._observe_stopped("local", "key", 3)["samples"] == 2
