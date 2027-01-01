"""Verify image smokes execute the archive's bytes and always remove owned containers."""
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from emule_test_harness.script_modules import load_script_module

smoke = load_script_module("smoke_rust_container", "smoke-rust-container.py")


def write_oci(path, *, changed_config=False, duplicate=False):
    config = json.dumps({"os": "linux", "architecture": "amd64"}).encode()
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": config_digest}}).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    descriptor = {"digest": manifest_digest, "platform": {"os": "linux", "architecture": "amd64"}}
    index = json.dumps({"schemaVersion": 2, "manifests": [descriptor] * (2 if duplicate else 1)}).encode()
    index_digest = "sha256:" + hashlib.sha256(index).hexdigest()
    root = json.dumps({"schemaVersion": 2, "manifests": [{"digest": index_digest}]}).encode()
    with tarfile.open(path, "w") as archive:
        for name, data in (("index.json", root), ("blobs/sha256/" + index_digest[7:], index),
                           ("blobs/sha256/" + manifest_digest[7:], manifest),
                           ("blobs/sha256/" + config_digest[7:], config + b" " if changed_config else config)):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return {"manifestDigest": manifest_digest, "configDigest": config_digest}


def test_reads_exact_config_from_nested_buildkit_index(tmp_path):
    archive = tmp_path / "image.oci.tar"
    expected = write_oci(archive)
    assert smoke.oci_platform_identities(archive) == {"linux/amd64": expected}


@pytest.mark.parametrize("fault", ["changed", "duplicate"])
def test_rejects_changed_config_bytes_and_ambiguous_platforms(tmp_path, fault):
    archive = tmp_path / "image.oci.tar"
    write_oci(archive, changed_config=fault == "changed", duplicate=fault == "duplicate")
    with pytest.raises(RuntimeError, match="digest mismatch|repeats a runnable platform"):
        smoke.oci_platform_identities(archive)


def test_wrong_local_tag_cannot_pass_and_its_container_is_removed(monkeypatch):
    calls = []
    def docker(*arguments, **kwargs):
        calls.append(arguments)
        if arguments[:2] in (("container", "inspect"), ("network", "inspect")) and "--format" not in arguments:
            return subprocess.CompletedProcess(arguments, 1, "", "")
        if "{{.Internal}}" in arguments:
            return subprocess.CompletedProcess(arguments, 0, "true", "")
        return subprocess.CompletedProcess(arguments, 0, json.dumps({"digest": "sha256:" + "b" * 64}), "")
    monkeypatch.setattr(smoke, "docker", docker)
    with pytest.raises(RuntimeError, match="does not match the OCI archive"):
        smoke.smoke_platform("local/test:beta", "linux/amd64", {"manifestDigest": "sha256:" + "a" * 64})
    launch = next(call for call in calls if call[0] == "run")
    assert launch[launch.index("--pull") + 1] == "never"
    assert launch[launch.index("--label") + 1].startswith("io.emulebb.ci.image-smoke-owner=")
    name = launch[launch.index("--name") + 1]
    assert ("rm", "--force", name) in calls
    assert calls[-1][0:2] == ("network", "rm")
    assert "--internal" in next(call for call in calls if call[:2] == ("network", "create"))
    assert launch[launch.index("--dns") + 1] == "127.0.0.1"
    assert "settings set network.p2p.bindInterface eth0" in launch[-1]


def test_cleanup_failure_does_not_hide_original_image_mismatch(monkeypatch):
    def docker(*arguments, **kwargs):
        if arguments[0] == "rm":
            raise subprocess.TimeoutExpired(arguments, 1)
        if arguments[:2] in (("container", "inspect"), ("network", "inspect")) and "--format" not in arguments:
            return subprocess.CompletedProcess(arguments, 1, "", "")
        if "{{.Internal}}" in arguments:
            return subprocess.CompletedProcess(arguments, 0, "true", "")
        return subprocess.CompletedProcess(arguments, 0,
                                           json.dumps({"digest": "sha256:" + "b" * 64}), "")
    monkeypatch.setattr(smoke, "docker", docker)
    with pytest.raises(RuntimeError, match="does not match the OCI archive") as caught:
        smoke.smoke_platform("local/test:beta", "linux/amd64", {"manifestDigest": "sha256:" + "a" * 64})
    assert "cleanup failed" in caught.value.__notes__[0]


def test_external_network_cannot_be_used_for_first_run_smoke(monkeypatch):
    calls = []
    def docker(*arguments, **kwargs):
        calls.append(arguments)
        if arguments[:2] in (("container", "inspect"), ("network", "inspect")) and "--format" not in arguments:
            return subprocess.CompletedProcess(arguments, 1, "", "")
        return subprocess.CompletedProcess(arguments, 0, "false", "")
    monkeypatch.setattr(smoke, "docker", docker)
    with pytest.raises(RuntimeError, match="internal Docker network"):
        smoke.smoke_platform("local/test:beta", "linux/amd64", {"manifestDigest": "sha256:" + "a" * 64})
    assert not any(call[0] == "run" for call in calls)
    assert calls[-1][:2] == ("network", "rm")


@pytest.fixture
def image_runtime(monkeypatch):
    key = "synthetic-image-smoke-credential-123456"
    runtime = SimpleNamespace(
        calls=[], key=key, architecture="amd64", variant="debian", os_architecture=None, owner="1234 1235", pid="42",
        settings=f'[rest]\napi_key = "{key}"\n', http_status="200", auth_exit=0,
        app={"name": "eMuleBB", "version": "0.1.0-beta.2", "apiVersion": "v1",
             "build": "release", "platform": "x64", "lifecycle": {"state": "running"}},
        body=None,
        container_exit="0", shutdown_logs="INFO emulebb_daemon: running graceful network teardown\n",
        health_probes=0, ignore_health_proof=0, libc="2.41", minimum_libc="2.38", machine=None,
        libraries="libc.so.6 => /lib/libc.so.6 (0x1234)", certificates="Total found: 147",
    )
    def docker(*args, **kwargs):
        runtime.calls.append((args, kwargs))
        status, stdout = 0, ""
        if args[:2] in (("container", "inspect"), ("network", "inspect")) and "--format" not in args:
            status = 1
        elif "{{.Internal}}" in args or "{{.State.Running}}" in args:
            stdout = "true"
        elif "{{json .ImageManifestDescriptor}}" in args:
            stdout = json.dumps({"digest": "sha256:" + "a" * 64})
        elif "{{.State.ExitCode}}" in args:
            stdout = runtime.container_exit
        elif args[0] == "logs":
            assert args[1:3] == ("--tail", "256")
            assert any(call[0] == "stop" for call, _ in runtime.calls)
            stdout = runtime.shutdown_logs
        elif "{{json .Config.ExposedPorts}}" in args:
            stdout = json.dumps({port: {} for port in ("20017/tcp", "20019/tcp", "20020/udp")})
        elif '{{index .Config.Labels "io.emulebb.image.variant"}}' in args:
            stdout = runtime.variant
        elif args[0] == "exec":
            if args[-1] == "/etc/os-release" and "cat" in args:
                stdout = 'ID=debian\nVERSION_ID="13"\n'
            elif "cat" in args:
                stdout = (json.dumps({"boundAddress": "0.0.0.0:20017", "probeHost": "127.0.0.1",
                                      "probePort": 20017, "instanceId": "a" * 32})
                          if args[-1].endswith(".emulebb-rest-listener.json") else runtime.settings)
            elif "pgrep" in args:
                stdout = runtime.pid
            elif "ps" in args:
                stdout = runtime.owner
            elif "stat" in args:
                stdout = "1234:1235\n1234:1235\n1234:1235\n"
            elif "id" in args:
                stdout = "1234" if "-u" in args else "1235"
            elif "dpkg" in args:
                stdout = runtime.os_architecture or runtime.architecture
            elif "apk" in args:
                stdout = runtime.os_architecture or {"amd64": "x86_64", "arm64": "aarch64"}[runtime.architecture]
            elif "getconf" in args:
                stdout = "glibc " + runtime.libc
            elif "ldd" in args:
                stdout = runtime.libraries
            elif "openssl" in args:
                stdout = runtime.certificates
            elif "sha256sum" in args:
                stdout = "d" * 64 + "  " + args[-1]
            elif "curl" in args:
                if "--header" in args:
                    assert args[args.index("--header") + 1] == "@-" and "--interactive" in args
                    assert kwargs["input"] == f"X-API-Key: {runtime.key}\n"
                    status = runtime.auth_exit
                    body = runtime.body if runtime.body is not None else json.dumps({"data": runtime.app})
                    stdout = body + "\n" + runtime.http_status
                elif "--output" in args:
                    stdout = "401"
                else:
                    stdout = "eMuleBB WebUI"
            elif "/usr/local/bin/emulebb-rust-healthcheck" in args:
                if args[-1].startswith("/tmp/emulebb-health-"):
                    runtime.health_probes += 1
                    status = 0 if runtime.health_probes == runtime.ignore_health_proof else 1
            elif "test" not in args and "mkdir" not in args and "tee" not in args:
                pytest.fail(f"Unexpected exec command: {args}")
        elif args[0] not in {"network", "run", "port", "stop", "rm", "cp"}:
            pytest.fail(f"Unexpected Docker command: {args}")
        return subprocess.CompletedProcess(args, status, stdout, "")
    monkeypatch.setattr(smoke, "docker", docker)
    def readelf(args, **kwargs):
        assert args[:4] == ["readelf", "--wide", "--file-header", "--version-info"]
        machine = runtime.machine or {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}[runtime.architecture]
        return f"  Class:   ELF64\n  Machine:   {machine}\n  Name: GLIBC_{runtime.minimum_libc}\n"
    monkeypatch.setattr(smoke.subprocess, "check_output", readelf)
    return runtime


def run_image_runtime(runtime, **identity):
    return smoke.smoke_platform("local/test:beta", "linux/" + runtime.architecture,
                                {"manifestDigest": "sha256:" + "a" * 64, "configDigest": "sha256:" + "b" * 64},
                                **identity)


@pytest.mark.parametrize("architecture,app_cpu", [("amd64", "x64"), ("arm64", "arm64")])
@pytest.mark.parametrize("variant", ["debian", "alpine", "ubuntu"])
def test_image_proves_authenticated_release_and_real_daemon_identity(image_runtime, architecture, app_cpu, variant):
    image_runtime.architecture = architecture
    image_runtime.variant = variant
    image_runtime.app["platform"] = app_cpu
    result = run_image_runtime(image_runtime)
    assert (result["unauthenticatedStatus"], result["authenticatedStatus"]) == (401, 200)
    assert (result["daemonUid"], result["daemonGid"]) == (1234, 1235)
    assert (result["appBuild"], result["appPlatform"], result["appVersion"]) == ("release", app_cpu, "0.1.0-beta.2")
    assert {"appChannel", "appSourceRevision"}.isdisjoint(result)
    assert result["imageVariant"] == variant
    assert result["daemonShutdown"] == {"containerExit": 0, "teardownStarted": True,
                                         "teardownCompleted": False, "sigtermObserved": False}
    if variant == "debian":
        assert result["debianRuntime"]["caCertificates"] == 147
        assert result["debianRuntime"]["binaries"]["emulebb-profile-init"]["minimumGlibc"] == "2.38"
    assert result["listenerReceiptHealth"] == {
        "missingRejected": True, "malformedRejected": True, "staleRejected": True,
    }
    assert any(("apk" if variant == "alpine" else "dpkg") in args for args, _ in image_runtime.calls)
    assert image_runtime.key not in json.dumps(result)
    assert all(image_runtime.key not in str(args) for args, _ in image_runtime.calls)
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("architecture,app_cpu", [("amd64", "x64"), ("arm64", "arm64")])
def test_image_proves_expected_runtime_release_identity(image_runtime, architecture, app_cpu):
    image_runtime.architecture = architecture
    image_runtime.app.update(version="1.0.0", channel="stable", sourceRevision="c" * 40, platform=app_cpu)
    result = run_image_runtime(image_runtime, expected_version="1.0.0", expected_channel="stable",
                               expected_source="c" * 40)
    assert (result["appVersion"], result["appChannel"], result["appSourceRevision"], result["appPlatform"]) == (
        "1.0.0", "stable", "c" * 40, app_cpu,
    )


@pytest.mark.parametrize("fault", [
    "", "implicit", "different_root", "different_binary", "missing_db", "missing_lock",
    "opened", "other_error", "shadow_settings", "shadow_db", "shadow_lock", "symlink", "missing_file",
    "no_template", "template_link", "template_mode", "template_uid", "template_gid", "hardlink",
    "bad_digest", "wrong_digest_path", "extra_output",
])
def test_archive_daemon_owns_only_the_intended_profile(image_runtime, monkeypatch, fault):
    binary, profile = "/usr/lib/emulebb-rust/emulebb-rust", "/config/emulebb-rust"
    files = ["emulebb-rust-settings.toml", "emulebb-rust-metadata.db", ".emulebb-profile.lock"]
    template = "/usr/lib/emulebb-rust/" + files[0]
    seen, original = [], smoke.docker

    def docker(*args, **kwargs):
        if args[0] == "exec" and args[2] == "stat" and args[-1] == template:
            assert args[3:] == ("-c", "%u:%g:%a:%h", template)
            seen.append("template")
            modes = {"template_mode": "0:0:644:1", "template_uid": "1:0:600:1", "template_gid": "0:1:600:1",
                     "hardlink": "0:0:600:2"}
            return SimpleNamespace(stdout=modes.get(fault, "0:0:600:1") + "\n")
        if args[0] == "exec" and args[2:] == ("sha256sum", template):
            seen.append("digest")
            digest = "bad" if fault == "bad_digest" else "e" * 64
            path = "/tmp/shadow" if fault == "wrong_digest_path" else template
            extra = " excess" if fault == "extra_output" else ""
            return SimpleNamespace(stdout=f"{digest}  {path}{extra}\n")
        if args[0] == "exec" and "find" in args:
            assert all(path in args for path in ("/", "/config", "/data", "/tmp", "/run"))
            assert "-xdev" in args and "-printf" in args and all(name in args for name in files)
            seen.append("inventory")
            hits = [f"f:{profile}/{name}" for name in files]
            if fault == "missing_file":
                hits.pop()
            if fault == "symlink":
                hits[1] = f"l:{profile}/{files[1]}"
            if fault != "no_template":
                hits.append(("l:" if fault == "template_link" else "f:") + template)
            if fault.startswith("shadow_"):
                hits.append({"shadow_settings": "f:/tmp/" + files[0],
                             "shadow_db": "f:/usr/lib/emulebb-rust/" + files[1],
                             "shadow_lock": "f:/run/service/" + files[2]}[fault])
            return SimpleNamespace(stdout="\0".join(hits) + "\0")
        if args[:3] != ("exec", "--user", "1234:1235"):
            return original(*args, **kwargs)
        assert args[3].startswith("emulebb-rust-image-smoke-")
        if args[4:] == ("cat", "/proc/42/cmdline"):
            seen.append("args")
            root = "/tmp" if fault == "different_root" else profile
            cmd = [binary] if fault == "implicit" else [binary, "--profile", root]
            return SimpleNamespace(stdout="\0".join(cmd) + "\0")
        if args[4] == "sh":
            seen.append("open")
            assert "/proc/42" in args and binary in args and all(f"{profile}/{name}" in args for name in files[1:])
            script = args[args.index("-ec") + 1]
            assert "-ef" in script and "/exe" in script and "/fd/" in script
            markers = {"different_binary": "", "missing_db": "lease", "missing_lock": "database"}
            return SimpleNamespace(stdout=markers.get(fault, "database\nlease\n"))
        assert args[4:] == (binary, "--profile", profile, "settings", "get", "network.nickname")
        seen.append("contender")
        assert not kwargs["check"]
        error = "access denied" if fault == "other_error" else "profile is already in use: " + profile
        return SimpleNamespace(returncode=0 if fault == "opened" else 1, stderr=error)

    monkeypatch.setattr(smoke, "docker", docker)
    if fault:
        with pytest.raises(RuntimeError, match="profile") as error:
            run_image_runtime(image_runtime, verify_profile_ownership=True)
        assert image_runtime.key not in str(error.value)
        return
    result = run_image_runtime(image_runtime, verify_profile_ownership=True)
    assert seen == ["args", "open", "contender", "inventory", "template", "digest"]
    assert result["profileSelection"] == {
        "observedRoot": profile, "databaseOpen": True, "leaseOpen": True, "profileBusy": True,
        "outsideProfileFiles": False, "packagedTemplateSha256": "e" * 64,
    }
    assert image_runtime.key not in str(result)


def test_s6_retries_bad_settings_without_restarting_the_container(image_runtime, monkeypatch):
    token, owner = "d" * 32, "e" * 64
    error = f"Error: failed to parse settings {smoke._BOOTSTRAP}: invalid table header\n"
    observed, original = [], smoke.docker

    def docker(*args, **kwargs):
        if args[0] == "inspect" and ".RestartCount" in args[2]:
            return SimpleNamespace(stdout=f"{owner} true 0 {token}")
        if args == ("logs", "--tail", "256", owner):
            observed.append("reject")
            return SimpleNamespace(stdout="unrelated\n", stderr=error * observed.count("reject"))
        if args == ("exec", owner, "mv", smoke._SAVED_BOOTSTRAP, smoke._BOOTSTRAP):
            observed.append("restore")
            return SimpleNamespace(returncode=0)
        return original(*args, **kwargs)

    def retry(probe, **kwargs):
        assert probe() is None
        return probe()

    monkeypatch.setattr(smoke, "docker", docker)
    monkeypatch.setattr(smoke, "wait_for", retry)
    result = run_image_runtime(image_runtime, verify_startup_retry=True, run_id=token)
    assert observed == ["reject", "reject", "restore"]
    setup = next(args[-1] for args, _ in image_runtime.calls if args[0] == "run")
    assert setup.index("emulebb-profile-init") < setup.index(smoke._SAVED_BOOTSTRAP) < setup.index("exec /init")
    assert result["startupRetry"] == {
        "supervisor": "s6", "cause": "invalid-settings", "rejectionsBeforeCorrection": 2,
        "failedRetriesBeforeCorrection": 1, "dockerRestarts": 0, "sameContainer": True,
        "oneAuthenticatedDaemonAfterCorrection": True,
    }
    assert image_runtime.key not in str(result["startupRetry"])


@pytest.mark.parametrize("fault", ["restarted", "replaced", "foreign", "stopped"])
def test_supervision_rejects_ownership_change_before_repair(monkeypatch, fault):
    token, owner = "a" * 32, "b" * 64
    correct = f"{owner} true 0 {token}"
    states = iter((correct, {
        "restarted": f"{owner} true 1 {token}", "replaced": f"{'c' * 64} true 0 {token}",
        "foreign": f"{owner} true 0 {'d' * 32}", "stopped": f"{owner} false 0 {token}",
    }[fault]))

    def docker(*args, **kwargs):
        if args[0] == "inspect":
            return SimpleNamespace(stdout=next(states))
        assert args[0] == "logs"
        return SimpleNamespace(stdout=f"Error: failed to parse settings {smoke._BOOTSTRAP}: invalid\n" * 2, stderr="")

    monkeypatch.setattr(smoke, "docker", docker)
    with pytest.raises(RuntimeError, match="running image-smoke owner|container changed"):
        smoke._restore_after_retries("test", token)


@pytest.mark.parametrize("option", ["--verify-startup-retry", "--verify-profile-ownership"])
def test_archive_checks_are_unavailable_in_compose(monkeypatch, capsys, option):
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", "--plain-compose", "bundle",
                                     "--image", "local/test:stable", option])
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2
    assert "requires an isolated --archive" in capsys.readouterr().err


def test_exact_candidate_proves_sigterm_and_completed_daemon_shutdown(image_runtime):
    image_runtime.shutdown_logs = (
        'INFO emulebb_daemon::shutdown: shutdown requested via process signal signal="SIGTERM"\n'
        'INFO emulebb_daemon: running graceful network teardown\n'
        'INFO emulebb_rust: daemon shutdown completed\n'
    )
    result = run_image_runtime(image_runtime, require_shutdown_completion=True)
    assert result["daemonShutdown"] == {"containerExit": 0, "teardownStarted": True,
                                         "teardownCompleted": True, "sigtermObserved": True}


def test_retained_image_can_observe_legacy_sigterm_without_claiming_completion(image_runtime):
    image_runtime.shutdown_logs = (
        "INFO emulebb_daemon::shutdown: shutdown requested via SIGTERM\n"
        "INFO emulebb_daemon: running graceful network teardown\n"
    )
    assert run_image_runtime(image_runtime)["daemonShutdown"] == {
        "containerExit": 0, "teardownStarted": True, "teardownCompleted": False, "sigtermObserved": True,
    }


@pytest.mark.parametrize("logs,exit_code,strict,message", [
    ("", "0", False, "no daemon teardown start marker"),
    ("running graceful network teardown\n", "0", True, "must prove daemon SIGTERM"),
    ("running graceful network teardown\ndaemon shutdown completed\n", "0", True, "must prove daemon SIGTERM"),
    ("running graceful network teardown\ngraceful network teardown timed out; forcing shutdown\n", "0", False,
     "daemon reported a shutdown failure"),
    ("running graceful network teardown\ndaemon terminated with an error\n", "0", False,
     "daemon reported a shutdown failure"),
    ("running graceful network teardown\ndaemon shutdown completed\n", "137", False, "exit 137"),
])
def test_image_rejects_incomplete_or_failed_shutdown(image_runtime, logs, exit_code, strict, message):
    image_runtime.shutdown_logs = logs
    image_runtime.container_exit = exit_code
    with pytest.raises(RuntimeError, match=message):
        run_image_runtime(image_runtime, require_shutdown_completion=strict)
    assert image_runtime.calls[-2][0][:2] == ("rm", "--force")
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("field,value", [
    ("version", "0.9.0"), ("channel", "nightly"), ("channel", None),
    ("sourceRevision", "d" * 40), ("sourceRevision", None),
])
def test_image_rejects_wrong_runtime_release_identity(image_runtime, field, value):
    image_runtime.app.update(version="1.0.0", channel="stable", sourceRevision="c" * 40)
    if value is None:
        del image_runtime.app[field]
    else:
        image_runtime.app[field] = value
    with pytest.raises(RuntimeError, match="expected version, channel and source revision"):
        run_image_runtime(image_runtime, expected_version="1.0.0", expected_channel="stable", expected_source="c" * 40)
    assert image_runtime.calls[-2][0][:2] == ("rm", "--force")
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("system,machine,server,selected", [
    ("Linux", "x86_64", "linux/amd64", []),
    ("Linux", "x86_64", "linux/amd64", ["linux/amd64", "linux/arm64"]),
    ("Linux", "x86_64", "linux/amd64", ["linux/arm64"]),
    ("Linux", "aarch64", "linux/amd64", ["linux/arm64"]),
    ("Linux", "unknown", "linux/arm64", ["linux/arm64"]),
    ("Darwin", "x86_64", "linux/amd64", ["linux/amd64"]),
])
def test_archive_ownership_rejects_non_native_hosts_before_loading(
        tmp_path, monkeypatch, system, machine, server, selected):
    archive = tmp_path / "image.oci.tar"
    archive.write_bytes(b"archive")
    monkeypatch.setattr(smoke, "oci_platform_identities", lambda _path: {"linux/amd64": {}, "linux/arm64": {}})
    platforms = [arg for cpu in selected for arg in ("--platform", cpu)]
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", "--archive", str(archive),
                                     "--image", "local/test:stable", "--verify-profile-ownership", *platforms])
    monkeypatch.setattr(smoke.host_platform, "machine", lambda: machine)
    monkeypatch.setattr(smoke.host_platform, "system", lambda: system)

    def docker(*args, **kwargs):
        assert args == ("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
        return SimpleNamespace(stdout=server + "\n")

    monkeypatch.setattr(smoke, "docker", docker)
    with pytest.raises(RuntimeError, match="native"):
        smoke.main()


@pytest.mark.parametrize("machine,platform", [("x86_64", "linux/amd64"), ("aarch64", "linux/arm64")])
def test_native_profile_host_matches_local_linux_and_docker(monkeypatch, machine, platform):
    monkeypatch.setattr(smoke.host_platform, "machine", lambda: machine)
    monkeypatch.setattr(smoke.host_platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke, "docker", lambda *args: SimpleNamespace(stdout=platform + "\n"))
    smoke._require_native_linux(platform, "Profile ownership")


def test_archive_cli_binds_expected_runtime_identity_to_the_manifest(tmp_path, monkeypatch):
    archive = tmp_path / "image.oci.tar"
    expected_manifest = write_oci(archive)
    report = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", "--archive", str(archive),
                                     "--image", "local/test:stable", "--platform", "linux/amd64",
                                     "--release-version", "1.0.0", "--expected-channel", "stable",
                                     "--expected-source-sha", "c" * 40, "--report-path", str(report),
                                     "--require-daemon-shutdown-completion"])

    def docker(*arguments, **kwargs):
        assert arguments == ("load", "--input", str(archive))
        return subprocess.CompletedProcess(arguments, 0, "", "")

    def smoke_platform(image, platform, manifest, *, run_id, expected_version, expected_channel, expected_source,
                       require_shutdown_completion):
        assert (image, platform, manifest) == ("local/test:stable", "linux/amd64", expected_manifest)
        assert (expected_version, expected_channel, expected_source) == ("1.0.0", "stable", "c" * 40)
        assert require_shutdown_completion
        return {"platform": platform, "appVersion": "1.0.0", "appChannel": "stable", "appSourceRevision": "c" * 40}

    monkeypatch.setattr(smoke, "docker", docker)
    monkeypatch.setattr(smoke, "smoke_platform", smoke_platform)
    assert smoke.main() == 0
    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert evidence["schema"] == "emulebb.rust.image-smoke/5"
    assert evidence["archiveSha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert evidence["platforms"][0]["appSourceRevision"] == "c" * 40


@pytest.mark.parametrize("flags,message", [
    (["--release-version", "1.0.0", "--expected-channel", "stable"], "OCI runtime identity requires"),
    (["--release-version", "1.0.0", "--expected-channel", "stable", "--expected-source-sha", "c" * 8],
     "must be a full lowercase commit SHA"),
])
def test_archive_cli_rejects_incomplete_release_identity(monkeypatch, capsys, flags, message):
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", "--archive", "image.oci.tar",
                                     "--image", "local/test:stable", *flags])
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("lane", ["nas", "plain"])
def test_compose_cli_uses_channel_and_existing_mirror_authority(lane, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", f"--{lane}-compose", "bundle",
                                     "--image", "public", "--platform", "linux/amd64", "--release-version", "1.0.0",
                                     "--scratch-root", str(tmp_path), f"--{lane}-test-image", "mirror",
                                     f"--{lane}-expected-source-sha", "c" * 40, "--expected-channel", "stable"])

    def smoke_compose(compose, share, image, platform, version, scratch_root, report, **identity):
        assert (image, platform, version) == ("public", "linux/amd64", "1.0.0")
        assert identity == {"plain": lane == "plain", "test_image": "mirror",
                            "expected_source": "c" * 40, "expected_channel": "stable",
                            "require_shutdown_completion": False}

    monkeypatch.setattr(smoke, "smoke_compose", smoke_compose)
    assert smoke.main() == 0


def test_compose_cli_rejects_channel_without_mirror_source(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["smoke-rust-container.py", "--plain-compose", "bundle",
                                     "--image", "public", "--platform", "linux/amd64", "--release-version", "1.0.0",
                                     "--scratch-root", str(tmp_path), "--expected-channel", "stable"])
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2
    assert "Compose channel verification requires the local mirror and its full trusted source SHA" in capsys.readouterr().err


@pytest.mark.parametrize("ordinal,fault", [(1, "missing"), (2, "malformed"), (3, "stale")])
def test_image_health_proof_refuses_false_positive_and_cleans_up(image_runtime, ordinal, fault):
    image_runtime.ignore_health_proof = ordinal
    with pytest.raises(RuntimeError, match=f"accepted a {fault}"):
        run_image_runtime(image_runtime)
    assert image_runtime.calls[-2][0][:2] == ("rm", "--force")
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("variant,os_architecture", [("unknown", None), ("debian", "arm64"), ("alpine", "aarch64")])
def test_image_rejects_unknown_variant_or_wrong_os_package_cpu(image_runtime, variant, os_architecture):
    image_runtime.variant, image_runtime.os_architecture = variant, os_architecture
    with pytest.raises(RuntimeError):
        run_image_runtime(image_runtime)
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("field,value,message", [
    ("machine", "AArch64", "ELF machine"),
    ("minimum_libc", "2.42", "needs glibc"),
    ("libraries", "libc.so.6 => not found", "unresolved"),
    ("certificates", "Total found: 0", "CA trust store"),
])
def test_debian_runtime_rejects_platform_or_runtime_incompatibility(image_runtime, field, value, message):
    setattr(image_runtime, field, value)
    with pytest.raises(RuntimeError, match=message):
        run_image_runtime(image_runtime)
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("fault", ["root-daemon", "multiple-pids", "http-201", "auth-rejected",
                                  "wrong-cpu", "debug", "stopping", "malformed-json", "missing-data"])
def test_invalid_live_identity_or_authenticated_response_cannot_pass(image_runtime, fault):
    if fault == "root-daemon":
        image_runtime.owner = "0 0"
    elif fault == "multiple-pids":
        image_runtime.pid = "42\n43"
    elif fault == "http-201":
        image_runtime.http_status = "201"
    elif fault == "auth-rejected":
        image_runtime.auth_exit = 22
    elif fault == "wrong-cpu":
        image_runtime.app["platform"] = "arm64"
    elif fault == "debug":
        image_runtime.app["build"] = "debug"
    elif fault == "stopping":
        image_runtime.app["lifecycle"]["state"] = "shuttingdown"
    else:
        image_runtime.body = "not JSON" if fault == "malformed-json" else "{}"
    with pytest.raises(RuntimeError) as caught:
        run_image_runtime(image_runtime)
    assert image_runtime.key not in str(caught.value)
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


@pytest.mark.parametrize("fault", ["missing", "retired-spelling", "short", "header-injection", "malformed"])
def test_configured_credential_errors_are_sanitized_and_cleanup_runs(image_runtime, fault):
    if fault == "missing":
        image_runtime.settings = "[rest]\n"
    elif fault == "retired-spelling":
        image_runtime.settings = '[rest]\napiKey = "' + image_runtime.key + '"\n'
    elif fault == "short":
        image_runtime.settings = '[rest]\napi_key = "short"\n'
    elif fault == "header-injection":
        image_runtime.settings = '[rest]\napi_key = "' + image_runtime.key + '\\r\\nX-Other: injected"\n'
    else:
        image_runtime.settings = '[rest]\napi_key = "' + image_runtime.key
    with pytest.raises(RuntimeError, match="Cannot read a valid configured image REST credential") as caught:
        run_image_runtime(image_runtime)
    assert image_runtime.key not in str(caught.value)
    assert not any("--header" in args for args, _ in image_runtime.calls)
    assert image_runtime.calls[-1][0][:2] == ("network", "rm")


def test_docker_wrapper_delivers_credentials_only_over_stdin(monkeypatch):
    calls = []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")
    monkeypatch.setattr(smoke.subprocess, "run", run)
    smoke.docker("exec", "--interactive", "owned", "curl", "--header", "@-", input="X-API-Key: synthetic\n")
    command, options = calls[0]
    assert "synthetic" not in str(command) and options["input"] == "X-API-Key: synthetic\n"


@pytest.mark.parametrize("fault", [
    None, "unsafe-service", "wrong-protocol", "writable-share", "named-volume",
    "command-override", "empty-entrypoint", "custom-ipam", "null-ipam",
])
def test_nas_compose_validates_the_exact_producer_topology(tmp_path, fault):
    image = "ghcr.io/emulebb/emulebb-rust@sha256:" + "a" * 64
    mounts = {target: tmp_path / target[1:] for target in ("/config", "/data", "/shared")}
    service = {"image": image, "environment": dict(smoke.NAS_IDENTITY), "networks": {"default": None},
               "ports": [dict(target=port, protocol=protocol, host_ip=host, published=str(published))
                         for (port, protocol), (host, published) in smoke.NAS_PORTS.items()],
               "volumes": [dict(type="bind", source=str(path), target=target, read_only=target == "/shared")
                           for target, path in mounts.items()]}
    # Compose's JSON projection includes these fields even when omitted by the producer.
    service.update(command=None, entrypoint=None)
    default_network = {"name": "fixture_default", "ipam": {}}
    config = {"name": "fixture", "services": {"emulebb-rust": service}, "networks": {"default": default_network}}
    if fault == "unsafe-service":
        service["network_mode"] = "host"
    elif fault == "wrong-protocol":
        service["ports"][-1]["protocol"] = "tcp"
    elif fault == "writable-share":
        service["volumes"][-1]["read_only"] = False
    elif fault == "named-volume":
        service["volumes"][0]["type"] = "volume"
    elif fault == "command-override":
        service["command"] = ["true"]
    elif fault == "empty-entrypoint":
        service["entrypoint"] = []
    elif fault == "custom-ipam":
        default_network["ipam"] = {"driver": "custom"}
    elif fault == "null-ipam":
        default_network["ipam"] = None
    if fault is None:
        assert smoke._nas_config(config, image, mounts) is service
    else:
        with pytest.raises(RuntimeError):
            smoke._nas_config(config, image, mounts)



@pytest.mark.parametrize("fault", [None, "wrong-pin", "extra-entry"])
def test_plain_bundle_checks_exact_entries_and_digest(tmp_path, fault):
    image = "ghcr.io/emulebb/emulebb-rust@sha256:" + "a" * 64
    archive_path = tmp_path / "plain.zip"
    stage = tmp_path / "stage"
    stage.mkdir()
    pinned = image if fault != "wrong-pin" else image[:-1] + "b"
    members = {".env": f"EMULEBB_IMAGE={pinned}\n", "compose.example.yaml": "services: {}\n", "SETUP.md": "# Setup\n"}
    if fault == "extra-entry":
        members["../extra"] = "unexpected"
    with ZipFile(archive_path, "w") as archive:
        for name, contents in members.items():
            archive.writestr(name, contents)
    report = {}
    if fault:
        with pytest.raises(RuntimeError, match="exactly its YAML|must pin"):
            smoke._plain_bundle(archive_path, stage, image, report)
        assert list(stage.iterdir()) == []
        return
    assert smoke._plain_bundle(archive_path, stage, image, report) == [
        "--env-file", str(stage / ".env"), "-f", str(stage / "compose.example.yaml"),
    ]
    assert report["bundleSha256"] == hashlib.sha256(archive_path.read_bytes()).hexdigest()
    assert report["composeSha256"] == {name: hashlib.sha256(data.encode()).hexdigest() for name, data in members.items()}


@pytest.mark.parametrize("fault", [None, "public-webui", "wrong-volume", "external-volume", "vpn-env"])
def test_plain_compose_validates_loopback_named_volumes_and_plain_environment(fault):
    image = "ghcr.io/emulebb/emulebb-rust@sha256:" + "a" * 64
    service = {"image": image, "environment": dict(smoke.PLAIN_IDENTITY), "networks": {"default": None},
               "restart": "unless-stopped", "command": None, "entrypoint": None,
               "ports": [dict(target=port, protocol=protocol, host_ip=host, published=str(published))
                         for (port, protocol), (host, published) in smoke.PLAIN_PORTS.items()],
               "volumes": [dict(type="volume", source=name, target=target, volume={})
                           for target, name in smoke.PLAIN_VOLUMES.items()]}
    config = {"name": "fixture", "services": {"emulebb-rust": service},
              "networks": {"default": {"name": "fixture_default", "ipam": {}}},
              "volumes": {name: {"name": f"fixture_{name}"} for name in smoke.PLAIN_VOLUMES.values()}}
    if fault == "public-webui":
        service["ports"][0]["host_ip"] = "0.0.0.0"
    elif fault == "wrong-volume":
        service["volumes"][0]["type"] = "bind"
    elif fault == "external-volume":
        config["volumes"][smoke.PLAIN_VOLUMES["/config"]]["external"] = True
    elif fault == "vpn-env":
        service["environment"]["EMULEBB_GLUETUN_DNS"] = "1.1.1.1:53"
    if fault:
        with pytest.raises(RuntimeError, match="Direct Compose"):
            smoke._plain_config(config, image)
    else:
        assert smoke._plain_config(config, image) is service


@pytest.mark.parametrize("failure", [ConnectionResetError, TimeoutError])
def test_nas_lan_probe_waits_for_both_protocols(monkeypatch, failure):
    outcomes = iter([failure(), {"tcpEd2kHelloAnswer": True, "udpKadPong": True}])
    calls = []

    def probe(tcp_port, udp_port):
        calls.append((tcp_port, udp_port))
        result = next(outcomes)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(smoke, "_lan_probe", probe)
    monkeypatch.setattr(smoke.time, "sleep", lambda seconds: None)
    assert smoke._nas_lan_probe(30019, 30020) == {"tcpEd2kHelloAnswer": True, "udpKadPong": True}
    assert calls == [(30019, 30020)] * 2


@pytest.mark.parametrize("fault", [None, "public-host", "wrong-port", "different-index", "rewritten-child"])
def test_nas_mirror_reads_exact_index_and_child_only_from_loopback(monkeypatch, fault):
    config = "sha256:" + "1" * 64
    child = json.dumps({"schemaVersion": 2, "config": {"digest": config}}).encode()
    child_digest = "sha256:" + hashlib.sha256(child).hexdigest()
    index = json.dumps({"schemaVersion": 2, "manifests": [{
        "platform": {"os": "linux", "architecture": "arm64"}, "digest": child_digest,
    }]}).encode()
    digest = "sha256:" + hashlib.sha256(index).hexdigest()
    image = "ghcr.io/emulebb/emulebb-rust@" + digest
    mirror = "127.0.0.1:54321/emulebb/emulebb-rust@" + digest
    if fault == "public-host":
        mirror = mirror.replace("127.0.0.1", "registry.example")
    if fault == "wrong-port":
        mirror = mirror.replace("54321", "65536")
    if fault == "different-index":
        mirror = mirror.replace(digest, "sha256:" + "2" * 64)
    bodies = {digest: index, child_digest: child + (b" " if fault == "rewritten-child" else b"")}
    requests = []

    class Connection:
        def __init__(self, host, port, *, timeout):
            assert (host, port) == ("127.0.0.1", 54321)

        def request(self, method, path, *, headers):
            assert (method, path.rpartition("/")[0]) == ("GET", "/v2/emulebb/emulebb-rust/manifests")
            self.digest = path.rpartition("/")[2]
            requests.append(self.digest)

        def getresponse(self):
            return SimpleNamespace(status=200, getheader=lambda key: self.digest,
                                   read=lambda _: bodies[self.digest])

        def close(self):
            pass

    monkeypatch.setattr(smoke.http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(smoke, "docker", lambda *args, **kwargs: pytest.fail("Mirror unexpectedly used Docker registry lookup"))
    if fault in {"public-host", "wrong-port", "different-index"}:
        with pytest.raises(ValueError, match="loopback"):
            smoke._nas_image_identity(image, "linux/arm64", mirror=mirror)
        assert requests == []
    elif fault == "rewritten-child":
        with pytest.raises(RuntimeError, match="differ from"):
            smoke._nas_image_identity(image, "linux/arm64", mirror=mirror)
    else:
        assert smoke._nas_image_identity(image, "linux/arm64", mirror=mirror) == {
            "imageManifestDigest": child_digest, "imageConfigDigest": config,
        }
        assert requests == [digest, child_digest]


@pytest.mark.parametrize("fault", [None, "discarded-unverified", "resumed", "lost-verified-bytes", "new-part", "completed"])
def test_nas_checkpoint_requires_the_same_stopped_verified_partial(monkeypatch, fault):
    checkpoint = {"partCount": 2, "presentBytes": 10_000_000, "verifiedBytes": 9_728_000}
    detail = {"intent": "stopped", "state": "stopped", "completedAt": None, "payloadVerified": False}
    counters = dict(checkpoint)
    if fault == "resumed":
        detail["intent"] = "started"
    elif fault == "lost-verified-bytes":
        counters["verifiedBytes"] = 0
    elif fault == "new-part":
        counters["verifiedBytes"] = smoke.NAS_TRANSFER_SIZE
    elif fault == "discarded-unverified":
        counters["presentBytes"] = counters["verifiedBytes"]
    elif fault == "completed":
        detail["payloadVerified"] = True

    def read(runtime, job, digest):
        assert runtime["containerId"] == "new-container" and job == "4" and digest == "f" * 32
        return detail, counters

    monkeypatch.setattr(smoke, "_nas_transfer_state", read)
    if fault not in {None, "discarded-unverified"}:
        with pytest.raises(RuntimeError, match="changed the stopped verified transfer checkpoint"):
            smoke._nas_require_checkpoint({"containerId": "new-container"}, "4", "f" * 32, checkpoint)
    else:
        smoke._nas_require_checkpoint({"containerId": "new-container"}, "4", "f" * 32, checkpoint)


@pytest.mark.parametrize("fault", [None, "size", "hash", "symlink", "wrong-delivery"])
def test_nas_resume_demands_exact_owned_delivery(monkeypatch, fault):
    runtime = {"containerId": "new-container"}
    digest = "b" * 64
    destination = "/data/incoming/" + smoke.NAS_FILE
    observed = []

    monkeypatch.setattr(smoke, "_nas_rest", lambda peer: ("http://127.0.0.1:12345", "synthetic-key"))
    monkeypatch.setattr(smoke, "_nas_transfer_action", lambda *action: observed.append(action))
    monkeypatch.setattr(smoke, "download_detail", lambda *args, **kwargs: {
        "state": "completed", "payloadVerified": True, "sizeBytes": smoke.NAS_TRANSFER_SIZE,
        "delivery": {"state": "delivered", "ownership": "owned",
                     "path": "/other/" + smoke.NAS_FILE if fault == "wrong-delivery" else destination},
    })

    def wait(probe, **kwargs):
        if probe() is not True:
            raise RuntimeError("No exact delivered fixture")
        return True

    def docker(*args, **kwargs):
        assert args[:4] == ("exec", "--user", "1234:1235", "new-container") and args[-1] == destination
        if "stat" in args:
            size = smoke.NAS_TRANSFER_SIZE + int(fault == "size")
            return SimpleNamespace(stdout=str(size))
        if "sha256sum" in args:
            return SimpleNamespace(stdout=f"{'e' * 64 if fault == 'hash' else digest}  {destination}")
        return SimpleNamespace(returncode=0 if fault == "symlink" else 1)

    monkeypatch.setattr(smoke, "wait_for", wait)
    monkeypatch.setattr(smoke, "docker", docker)
    if fault:
        with pytest.raises(RuntimeError, match="exact fixture size or SHA-256|No exact delivered fixture"):
            smoke._nas_finish_transfer(runtime, "4", "f" * 32, digest)
    else:
        smoke._nas_finish_transfer(runtime, "4", "f" * 32, digest)
    assert observed == [(runtime, "start", "4")]


@pytest.mark.parametrize("fault", [None, "image-reference", "native-manifest", "second-network"])
def test_nas_runtime_accepts_docker_index_id_and_binds_native_manifest(monkeypatch, fault):
    image_id = "sha256:" + "a" * 64
    image = "ghcr.io/emulebb/emulebb-rust@" + image_id
    manifest = "sha256:" + "b" * 64
    expected = {"image": image, "imageManifestDigest": manifest, "imageConfigDigest": "sha256:" + "c" * 64}
    networks = {"test_default": {"IPAddress": "172.17.0.2"}}
    if fault == "second-network":
        networks["other"] = {}
    state = {
        "Id": "container", "Image": image_id, "Mounts": [],
        "ImageManifestDescriptor": {"digest": "sha256:" + "d" * 64 if fault == "native-manifest" else manifest},
        "Config": {"Image": image if fault != "image-reference" else "another/index:tag",
                   "Labels": {"com.docker.compose.project": "test"}},
        "State": {"Running": True, "StartedAt": "start"},
        "HostConfig": {"NetworkMode": "test_default", "Dns": ["127.0.0.1"]},
        "NetworkSettings": {"Networks": networks, "Ports": {
            f"{port}/{protocol}": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
            for port, protocol in smoke.NAS_PORTS
        }},
    }

    def docker(*args, **kwargs):
        if args[:2] == ("container", "inspect"):
            stdout = json.dumps([state])
        else:
            stdout = {"pgrep": "42", "ps": "1234 1235", "stat": "1234:1235\n" * 3, "sh": ""}[args[2]]
        return SimpleNamespace(stdout=stdout, returncode=0)

    monkeypatch.setattr(smoke, "docker", docker)
    monkeypatch.setattr(smoke, "_host_http", lambda port, path: (200, "eMuleBB WebUI") if path == "/" else (401, ""))
    def authenticated_app(container, architecture, *, host_port, expected_version, expected_source, expected_channel):
        assert (container, architecture, host_port) == ("container", "amd64", 20017)
        assert expected_version == "1.2.3"
        return {"appVersion": expected_version, "appSourceRevision": expected_source, "appChannel": expected_channel}

    monkeypatch.setattr(smoke, "authenticated_app", authenticated_app)
    monkeypatch.setattr(smoke, "_configured_api_key", lambda container: "fixture-key")
    monkeypatch.setattr(smoke, "_start_isolated_lan_peer", lambda *args: "1")
    monkeypatch.setattr(smoke, "_nas_lan_probe", lambda *args: {})
    if fault:
        with pytest.raises(RuntimeError, match="does not match the pinned platform and owned Compose project"):
            smoke._nas_runtime("container", "linux/amd64", "1.2.3", "test", {}, expected, None)
    else:
        result = smoke._nas_runtime("container", "linux/amd64", "1.2.3", "test", {}, expected, None,
                                    expected_source="c" * 40, expected_channel="stable")
        assert result["bridgeIPv4"] == "172.17.0.2" and result["fixtureServerId"] == "1"
        assert (result["appVersion"], result["appSourceRevision"], result["appChannel"]) == ("1.2.3", "c" * 40, "stable")


def test_nas_lan_probe_reports_startup_timeout(monkeypatch):
    def probe(tcp_port, udp_port):
        raise ConnectionResetError()

    clock = iter([20, 50])
    monkeypatch.setattr(smoke, "_lan_probe", probe)
    monkeypatch.setattr(smoke, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    with pytest.raises(RuntimeError, match="did not become ready"):
        smoke._nas_lan_probe(30019, 30020)



def test_nas_pull_failure_retains_bounded_docker_error_without_signed_urls(monkeypatch):
    def pull(*arguments, timeout):
        assert timeout == 180
        raise subprocess.CalledProcessError(
            1, arguments, stderr="snapshot not found: https://registry.invalid/blob?signature=private\n" + "z" * 700,
        )

    monkeypatch.setattr(smoke, "docker", pull)
    with pytest.raises(RuntimeError, match=r"snapshot not found: \[registry URL\]") as failure:
        smoke._pull_nas_image("immutable-image", "linux/arm64")
    assert "private" not in str(failure.value)
    assert len(str(failure.value)) < 650
