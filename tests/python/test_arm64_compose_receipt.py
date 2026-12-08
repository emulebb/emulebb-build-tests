import base64
import gzip
import hashlib
import json

import pytest

from emule_test_harness import arm64_compose_receipt as receipt


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frame(name, raw):
    return b"\r\n".join([
        receipt.MARKER + f"FILE_BEGIN {name} {digest(raw)}".encode(),
        base64.b64encode(gzip.compress(raw)),
        b"",
        receipt.MARKER + f"FILE_END {name}".encode(),
    ])


@pytest.fixture
def evidence():
    authority = {
        "sourceSha": "a" * 40,
        "harnessSha": "b" * 40,
        "archiveSha256": "c" * 64,
        "ociManifestDigest": "sha256:" + "d" * 64,
        "imageManifestDigest": "sha256:" + "1" * 64,
        "imageConfigDigest": "sha256:" + "e" * 64,
        "version": "0.1.0-beta.2.nightly.20261206.g7da3b9d2",
        "templateSha256": {name: "0" * 64 for name in receipt.TEMPLATES.values()},
    }
    app = {"appVersion": authority["version"], "appBuild": "release",
           "appPlatform": "arm64", "appSourceRevision": authority["sourceSha"]}
    index = {
        **{k: authority[k] for k in ("sourceSha", "harnessSha", "archiveSha256", "ociManifestDigest", "version")},
        "platform": receipt.PLATFORM, "origin": "local-development",
        "publicationEligible": False, "registryCleanup": "passed", "stages": {},
    }
    manifest = authority["ociManifestDigest"]
    runtime = {
        "status": "passed", "platform": receipt.PLATFORM, "releaseVersion": authority["version"],
        "runtimeExecution": "native", "cleanup": "passed",
        "image": f"ghcr.io/emulebb/emulebb-rust@{manifest}", "imageManifestDigest": authority["imageManifestDigest"],
        "imageConfigDigest": authority["imageConfigDigest"],
        "runtimeImage": f"127.0.0.1:32768/emulebb/emulebb-rust@{manifest}",
    }
    files = {}
    for lane, name in receipt.REPORTS.items():
        template = receipt.TEMPLATES[lane]
        bundle = "f" * 64
        report = {**runtime, "bundleSha256": bundle, "composeSha256": {template: "0" * 64}}
        if lane == "plain":
            report["schema"] = "emulebb.rust.plain-compose-smoke/1"
            report.update(dict.fromkeys(("started", "restarted", "replaced"), app))
        else:
            report["schema"] = "emulebb.rust.gluetun-controlled-matrix/1"
            report["guardModes"] = {
                mode: {**report, **app, "schema": "emulebb.rust.gluetun-controlled-smoke/2", "vpnGuardMode": mode}
                for mode in ("off", "block")
            }
        files[name] = json.dumps(report).encode()
        index["stages"][lane] = {"exitCode": 0, "reportSha256": digest(files[name]), "bundleSha256": bundle}
    files[receipt.INDEX] = json.dumps(index).encode()
    return authority, files


def console_with(files):
    return b"\r\n".join([
        *(frame(name, data) for name, data in files.items()),
        receipt.MARKER + b"EXIT=0",
        b"\x1b[0m[ 400.955] reboot: Power down",
    ])


def test_exact_arm64_serial_keeps_guest_and_host_checks_separate(evidence):
    authority, files = evidence
    console = console_with(files)
    result = receipt.verify_arm64_compose_serial(console, authority)
    assert result["status"] == "serial-evidence-verified"
    assert result["publicationEligible"] is False
    assert result["hostLifecycleVerified"] is False
    host = {
        "status": "passed", "origin": "local-development", "coldCheckExit": 0,
        "guestExit": 0, "guestSmokeExit": 0, "parentUnchanged": True, "powerOff": True,
        "serialSha256": digest(console), "artifacts": {name: digest(raw) for name, raw in files.items()},
    }
    assert receipt.verify_arm64_compose_serial(console, authority, host)["hostLifecycleVerified"]
    with pytest.raises(ValueError, match="Host report parentUnchanged"):
        receipt.verify_arm64_compose_serial(console, authority, {**host, "parentUnchanged": False})


@pytest.mark.parametrize(("replacement", "error"), [
    ((b"Power down", b"Restarting system"), "incomplete"),
    ((b"EXIT=0", b"EXIT=0\r\nEMULEBB_ARM64_COMPOSE_EXIT=0"), "exit marker"),
    ((b"FILE_END plain-smoke.json", b"FILE_END replay.log"), "frame end"),
    ((b"FILE_BEGIN plain-smoke.json ", b"FILE_BEGIN plain-smoke.json 0"), "Malformed"),
])
def test_arm64_serial_rejects_invalid_lifecycle_or_frames(evidence, replacement, error):
    authority, files = evidence
    with pytest.raises(ValueError, match=error):
        receipt.verify_arm64_compose_serial(console_with(files).replace(*replacement), authority)


def test_self_consistent_serial_cannot_substitute_the_pinned_oci_config(evidence):
    authority, files = evidence
    authority["imageConfigDigest"] = "sha256:" + "1" * 64
    with pytest.raises(ValueError, match="imageConfigDigest"):
        receipt.verify_arm64_compose_serial(console_with(files), authority)


def test_gluetun_matrix_needs_a_successful_block_run(evidence):
    authority, files = evidence
    gluetun = json.loads(files["gluetun-smoke.json"])
    gluetun["guardModes"]["block"]["status"] = "failed"
    files["gluetun-smoke.json"] = json.dumps(gluetun).encode()
    index = json.loads(files[receipt.INDEX])
    index["stages"]["gluetun"]["reportSha256"] = digest(files["gluetun-smoke.json"])
    files[receipt.INDEX] = json.dumps(index).encode()
    with pytest.raises(ValueError, match="gluetun block status"):
        receipt.verify_arm64_compose_serial(console_with(files), authority)


def test_local_default_guard_run_keeps_its_single_smoke_schema(evidence):
    authority, files = evidence
    gluetun = json.loads(files["gluetun-smoke.json"])["guardModes"]["off"]
    files["gluetun-smoke.json"] = json.dumps(gluetun).encode()
    index = json.loads(files[receipt.INDEX])
    index["stages"]["gluetun"]["reportSha256"] = digest(files["gluetun-smoke.json"])
    files[receipt.INDEX] = json.dumps(index).encode()
    proof = receipt.verify_arm64_compose_serial(console_with(files), authority)
    assert proof["smokeSchemas"]["gluetun"] == "emulebb.rust.gluetun-controlled-smoke/2"
    assert proof["publicationEligible"] is False


def test_preloaded_helper_proof_must_match_the_pinned_media_and_guest_stage(evidence):
    authority, files = evidence
    pin = "a" * 64
    authority["preloadedHelpersSha256"] = pin
    with pytest.raises(ValueError, match="preloadedHelpersSha256"):
        receipt.verify_arm64_compose_serial(console_with(files), authority)
    metadata = {"preloadedHelpersSha256": pin, "preloadedHelpers": {"capture": {"configDigest": "sha256:" + "c" * 64}}}
    gluetun = json.loads(files["gluetun-smoke.json"])["guardModes"]["off"]
    files["gluetun-smoke.json"] = json.dumps({**gluetun, **metadata}).encode()
    index = json.loads(files[receipt.INDEX])
    index.update(metadata)
    index["stages"]["gluetun"]["reportSha256"] = digest(files["gluetun-smoke.json"])
    files[receipt.INDEX] = json.dumps(index).encode()
    assert receipt.verify_arm64_compose_serial(console_with(files), authority)["preloadedHelpersSha256"] == pin
    files["gluetun-smoke.json"] = json.dumps({**gluetun, **metadata, "preloadedHelpersSha256": "b" * 64}).encode()
    index["stages"]["gluetun"]["reportSha256"] = digest(files["gluetun-smoke.json"])
    files[receipt.INDEX] = json.dumps(index).encode()
    with pytest.raises(ValueError, match="gluetun preloadedHelpersSha256"):
        receipt.verify_arm64_compose_serial(console_with(files), authority)
