import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import portable_cidata_media as media
from emule_test_harness import portable_i686_tools as i686_tools
from emule_test_harness.mechanical_guest_volume import LEASE_NAME


def _pin(path, data):
    path.write_bytes(data)
    return media.Input(path, hashlib.sha256(data).hexdigest())


def test_local_single_transfer_rebind_changes_only_the_verified_launcher_argument():
    runner = b'command = [python, "--retained-package-sha256", pins["packageSha256"]]\n'
    diagnostic = media.local_single_transfer_runner(runner)
    assert diagnostic.replace(b'"--local-portable-single-transfer", ', b"", 1) == runner
    for invalid in (b"missing invocation", runner * 2, diagnostic):
        with pytest.raises(ValueError, match="one unmodified"):
            media.local_single_transfer_runner(invalid)


@pytest.fixture
def i686_offline_tools(tmp_path):
    native, supplement = tmp_path / "debs", tmp_path / "supplement"
    native.mkdir()
    supplement.mkdir()
    rows = []
    for package in ("perl-base", "binutils", "git", *(f"package-{i}" for i in range(30))):
        name = f"{package}_1-i686_i386.deb"
        path = (supplement if package == "perl-base" else native) / name
        pin = _pin(path, package.encode())
        rows.append({"package": package, "version": "1-i686", "architecture": "i386", "file": name, "sha256": pin.digest})
    return {"nativeTools": rows}, native, supplement


@pytest.mark.parametrize("fault", ["missing", "replaced", "extra", "directory", "architecture", "path"])
def test_i686_rejects_missing_replaced_or_unexpected_debs(i686_offline_tools, fault):
    pins, native, supplement = i686_offline_tools
    path = native / pins["nativeTools"][1]["file"]
    if fault in {"missing", "directory"}:
        path.unlink()
        if fault == "directory":
            path.mkdir()
    elif fault == "replaced":
        path.write_bytes(b"changed")
    elif fault == "extra":
        (native / "unexpected_i386.deb").touch()
    elif fault == "architecture":
        pins["nativeTools"][1]["architecture"] = "amd64"
    else:
        pins["nativeTools"][1]["file"] = "../unexpected_i386.deb"
    with pytest.raises(ValueError, match="(?i)retained i686 tool package"):
        i686_tools.verified_debs(pins, native, supplement)


def test_i686_injects_verified_tools_before_existing_guest_launcher(tmp_path, i686_offline_tools):
    pytest.importorskip("pycdlib")
    pins, native, supplement = i686_offline_tools
    runner = tmp_path / "runner.py"
    runner.write_bytes(b"def main():\n    prepare_guest(pins, work)\n")
    files = {"runner.py": runner}
    media._i686_offline_tools(files, pins, [native, supplement])
    assert set(files) == {"runner.py", "offline-tools.py", *(f"debs/{row['file']}" for row in pins["nativeTools"])}
    source = runner.read_bytes()
    assert source.index(b'require(sha(MEDIA / "offline-tools.py")') < source.index(b'run_path(str(MEDIA')
    assert source.index(b'"prepare_offline_tools"](MEDIA, pins)') < source.index(b"    prepare_guest(pins, work)")
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    media._assemble(tmp_path / "proof.iso", "i686", files, hashes)


@pytest.mark.parametrize("module_missing", [False, True])
def test_i686_installs_local_verified_debs_then_checks_guest_modules(i686_offline_tools, monkeypatch, capsys, module_missing):
    pins, native, supplement = i686_offline_tools
    perl, = supplement.iterdir()
    (native / perl.name).write_bytes(perl.read_bytes())
    calls = []
    monkeypatch.setattr(i686_tools.platform, "machine", lambda: "i686")
    monkeypatch.setattr(i686_tools.platform, "freedesktop_os_release", lambda: {"VERSION_CODENAME": "bookworm"})
    monkeypatch.setattr(i686_tools.struct, "calcsize", lambda _: 4)

    def output(command, **_):
        calls.append(command)
        return {"--print-architecture": "i386\n", "--audit": "", "--version": "ready\n"}[command[1]]

    def run(command, **kwargs):
        calls.append(command)
        if command[0] == "dpkg-query":
            return SimpleNamespace(returncode=1)
        if command[:2] == ["dpkg", "-i"]:
            assert all(Path(path).parent == native for path in command[2:])
            assert len(command[2:]) == 33 and kwargs["env"]["DEBIAN_FRONTEND"] == "noninteractive"
        if module_missing and command[0] == i686_tools.sys.executable:
            raise i686_tools.subprocess.CalledProcessError(1, command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(i686_tools.subprocess, "check_output", output)
    monkeypatch.setattr(i686_tools.subprocess, "run", run)
    if module_missing:
        with pytest.raises(i686_tools.subprocess.CalledProcessError):
            i686_tools.prepare_offline_tools(native.parent, pins)
    else:
        i686_tools.prepare_offline_tools(native.parent, pins)
    assert [call[0] for call in calls[-4:-1]] == ["git", "readelf", "zstd"]
    assert "import jsonschema, psutil, sqlite3, yaml" in calls[-1][-1]
    assert ('"installed": 33' in capsys.readouterr().out) is not module_missing


@pytest.mark.parametrize(("target", "local", "template"), [
    ("ppc64le", True, media.I686_TOOL_TEMPLATE), ("i686", False, media.I686_TOOL_TEMPLATE), ("i686", True, "0" * 64),
])
def test_i686_native_tools_refuse_other_modes_or_template_before_staging(monkeypatch, capsys, target, local, template):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    argv = ["portable_cidata_media", target, "--source-sha", "a" * 40, "--harness-sha", "b" * 40,
            "--manifest-sha256", "d" * 64, "--output", "unused.iso", "--receipt", "unused.json",
            "--i686-native-tools", "archives", "supplement", "--template", "template.iso", template,
            "--template-inputs", "template.json", media.I686_TOOL_INPUTS]
    if local:
        argv += ["--local-single-transfer"]
    for flag in ("package", "rust-git", "harness-git", "contract"):
        argv += [f"--{flag}", "unused", "b" * 64]
    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit) as error:
        media.main()
    assert error.value.code == 2
    assert "Offline i686 tools require" in capsys.readouterr().err


@pytest.mark.parametrize("fault", [None, "dependency", "outside-input", "outside-output", "leased"])
def test_local_cidata_guards_inputs_and_stages_under_the_selected_volume(monkeypatch, tmp_path, fault):
    workspace, reports, volume = [tmp_path / name for name in ("workspace", "reports", "mechanical")]
    for directory in (workspace, reports, volume):
        directory.mkdir()
    monkeypatch.setattr(media, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(media, "get_workspace_output_root", lambda: reports)
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(media, "find_spec", lambda name: None if fault == "dependency" else object())
    package = reports / "emulebb-rust-v0.1.1-linux-ppc64le-gnu.tar.zst"
    package.touch()
    package.with_name(package.name + ".manifest.json").touch()
    package.with_name(package.name.removesuffix(".tar.zst") + ".sbom.spdx.json").touch()
    exact_input = (tmp_path if fault == "outside-input" else reports) / "fixture"
    exact_input.touch()
    iso = (reports if fault == "outside-output" else volume) / "diagnostic.iso"
    receipt = reports / "receipt.json"
    argv = ["portable_cidata_media", "ppc64le", "--local-single-transfer", "--source-sha", "a" * 40, "--harness-sha",
            "b" * 40, "--manifest-sha256", "d" * 64, "--output", str(iso), "--receipt", str(receipt)]
    for flag in ("package", "rust-git", "harness-git", "template", "template-inputs", "contract"):
        argv.extend((f"--{flag}", str(package if flag == "package" else exact_input), "b" * 64))
    monkeypatch.setattr("sys.argv", argv)
    seen = []

    def prepare(_args, output, result, fresh_s390x):
        assert (volume / LEASE_NAME).is_dir()
        seen.append((output, result, fresh_s390x))

    monkeypatch.setattr(media, "_prepare_media", prepare)
    if fault == "leased":
        (volume / LEASE_NAME).mkdir()
    if fault is None:
        media.main()
        assert seen == [(iso, receipt, False)]
    else:
        with pytest.raises(SystemExit):
            media.main()
        assert not seen
    assert (volume / LEASE_NAME).exists() is (fault == "leased")


@pytest.mark.parametrize("bad", ["../outside", "debs/..", "debs/file:stream", "inputs.json", "user-data"])
def test_template_cannot_escape_or_override_cidata_members(bad):
    files = dict.fromkeys(("contract.yaml", "run-package.py", "rust-git.tar.gz", "harness-git.tar.gz", bad), "1" * 64)
    with pytest.raises(ValueError, match="Unsupported member"):
        media._members("ppc64le", {"runtimePlatform": "ppc64le", "files": files})


def test_archive_verification_proves_the_exact_clean_development_package(tmp_path):
    version, source = "0.1.0-beta.2", "a" * 40
    stem = f"emulebb-rust-v{version}-linux-s390x-gnu"
    package = _pin(tmp_path / f"{stem}.tar.zst", b"exact package")
    sbom = _pin(tmp_path / f"{stem}.sbom.spdx.json", b"exact SBOM")
    record = {"schema": "emulebb.rust.package/2", "version": version, "channel": "development",
              "origin": "local-development", "sourceDirty": False, "platform": "linux-s390x-gnu",
              "target": "s390x-unknown-linux-gnu", "source": {"emulebbRust": {"commit": source}},
              "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name,
              "sbomSha256": sbom.digest}
    manifest = _pin(package.path.with_name(package.path.name + ".manifest.json"), json.dumps(record).encode())
    assert media._archive("s390x", package, manifest.digest, source) == (record, manifest, sbom)
    with pytest.raises(ValueError, match="exact clean archive"):
        media._archive("s390x", package, manifest.digest, "b" * 40)
    with pytest.raises(ValueError, match="expected SHA-256"):
        media._archive("s390x", package, "0" * 64, source)


@pytest.mark.parametrize("target", ["ppc64le", "i686"])
def test_media_round_trip_preserves_guest_contract_and_updates_exact_package(target, tmp_path):
    pytest.importorskip("pycdlib")
    common = {"sourceSha": "1" * 40, "harnessSha": "2" * 40, "version": "0.0.0"}
    if target == "i686":
        payload = {name: name.encode() for name in media.I686_IDS if name != "inputs.json"}
        inventory = "mediaFiles"
        common["publicationEligible"] = False
    else:
        payload = {name: name.encode() for name in (
            "contract.yaml", "run-package.py", "rust-git.tar.gz", "harness-git.tar.gz", "debs/library.deb",
            "release/old.tar.zst", "user-data", "network-config",
        )}
        payload["meta-data"] = b"instance-id: historical\nlocal-hostname: isolated-port-proof\n"
        inventory = "files"
        common["runtimePlatform"] = target

    base = tmp_path / "base"
    base.mkdir()
    files = {}
    hashes = {}
    for name, data in payload.items():
        path = base / name
        path.parent.mkdir(exist_ok=True)
        pin = _pin(path, data)
        files[name], hashes[name] = path, pin.digest
    pins = {**common, inventory: {name: sha for name, sha in hashes.items() if name not in media.CLOUD_MEMBERS}}
    inputs = json.dumps(pins).encode()
    pin = _pin(base / "inputs.json", inputs)
    files["inputs.json"], hashes["inputs.json"] = pin.path, pin.digest
    old, new = tmp_path / "old.iso", tmp_path / "new.iso"
    media._assemble(old, target, files, hashes)

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    extracted = media._extract_template(old, target, pins, inputs, scratch)
    package, manifest, sbom, rust, harness = [
        _pin(tmp_path / name, name.encode()) for name in ("new.tar.zst", "new.manifest.json", "new.sbom.json",
                                                         "rust.tar.gz", "harness.tar.gz")
    ]
    source, witness = "3" * 40, "4" * 40
    archive = {"version": "0.1.0", "channel": "development", "source": {"emulebbTooling": {"commit": "5" * 40}}}
    new_hashes = media._rebind(target, extracted, pins, package, manifest, sbom, rust, harness,
                               source=source, harness=witness, archive=archive, directory=scratch)
    media._assemble(new, target, extracted, new_hashes)
    refreshed = json.loads(extracted["inputs.json"].read_bytes())
    assert refreshed["sourceSha"] == source and refreshed["harnessSha"] == witness
    assert refreshed["packageSha256"] == package.digest
    assert refreshed[inventory]["contract.yaml"] == hashes["contract.yaml"]
    if target == "i686":
        assert refreshed[inventory]["package.zst"] == package.digest
        assert refreshed["publicationEligible"] is False
    else:
        assert refreshed[inventory]["release/new.tar.zst"] == package.digest
        assert "release/old.tar.zst" not in refreshed[inventory]
        assert b"instance-id: emulebb-ppc64le-333333333333-" in extracted["meta-data"].read_bytes()

    check = tmp_path / "check"
    check.mkdir()
    with pytest.raises(ValueError, match="Template disc and retained inputs receipt differ"):
        media._extract_template(old, target, pins, b"changed receipt", check)


@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_hosted_ibm_z_archive_requires_the_current_run_attempt_and_source(tmp_path, monkeypatch, channel):
    source = "abcdef01" * 5
    repository = "emulebb/emulebb-rust" if channel == "stable" else "emulebb/emulebb-build"
    workflow_sha = source if channel == "stable" else "a" * 40
    for key, value in {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": repository,
                       "GITHUB_RUN_ID": "1234", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": workflow_sha}.items():
        monkeypatch.setenv(key, value)
    workflow = media._hosted_workflow()
    version = "0.1.0" if channel == "stable" else f"0.1.0-beta.2.nightly.20261208.g{source[:8]}"
    stem = f"emulebb-rust-v{version}-linux-s390x-gnu"
    package = _pin(tmp_path / f"{stem}.tar.zst", b"exact package")
    sbom = _pin(tmp_path / f"{stem}.sbom.spdx.json", b"exact SBOM")
    manifest = package.path.with_name(package.path.name + ".manifest.json")
    record = {"schema": "emulebb.rust.package/2", "version": version, "channel": channel,
              "origin": "github-actions", "workflow": workflow, "sourceDirty": False, "platform": "linux-s390x-gnu",
              "target": "s390x-unknown-linux-gnu", "source": {"emulebbRust": {"commit": source}},
              "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name,
              "sbomSha256": sbom.digest}
    pin = _pin(manifest, json.dumps(record).encode())
    assert media._archive("s390x", package, pin.digest, source, workflow, channel) == (record, pin, sbom)
    with pytest.raises(ValueError, match="local development origin"):
        media._archive("s390x", package, pin.digest, source)
    for key, other in {"repository": "a/fork", "runId": "1235", "runAttempt": "1", "workflowSha": "b" * 40}.items():
        with pytest.raises(ValueError, match="this workflow run and attempt"):
            media._archive("s390x", package, pin.digest, source, {**workflow, key: other}, channel)
    wrong_source = "b" * 40
    record["source"]["emulebbRust"]["commit"] = wrong_source
    pin = _pin(manifest, json.dumps(record).encode())
    with pytest.raises(ValueError, match="this workflow run and attempt"):
        media._archive("s390x", package, pin.digest, wrong_source, workflow, channel)
    monkeypatch.delenv("GITHUB_WORKFLOW_SHA")
    with pytest.raises(ValueError, match="current GitHub Actions run context"):
        media._hosted_workflow()


@pytest.mark.parametrize("target", ["armv7", "riscv64", "ppc64le", "i686"])
@pytest.mark.parametrize("branch,publish", [("feature/ports", False), ("main", False), ("main", True)])
def test_signed_gnu_archive_requires_this_stable_target_and_attempt(tmp_path, monkeypatch, target, branch, publish):
    source, version = "a" * 40, "0.1.2"
    ref = f"refs/heads/{branch}"
    event = tmp_path / "event.json"
    inputs = {
        "ref": source, "platform_profile": "full", f"gnu_{target}": "true",
        "stable_rehearsal": "false" if publish else "true", "publish_stable": f"rust-v{version}" if publish else "",
    }
    for name, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "emulebb/emulebb-rust", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source, "GITHUB_EVENT_PATH": str(event),
        "GITHUB_REF": ref, "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": branch,
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/release.yml@{ref}",
        "GITHUB_RUN_ID": "1234", "GITHUB_RUN_ATTEMPT": "2", "RELEASE_VERSION": version,
        "GNU_RUNTIME_PORT": target, "GNU_RUNTIME_TARGET": media.GNU_TARGETS[target],
    }.items():
        monkeypatch.setenv(name, value)
    event.write_text(json.dumps({"inputs": inputs}), encoding="utf-8")
    workflow, channel = media._gnu_guest_workflow(target, source)
    assert channel == "stable" and workflow == media._hosted_workflow()
    stem = f"emulebb-rust-v{version}-linux-{target}-gnu"
    package = _pin(tmp_path / f"{stem}.tar.zst", b"exact package")
    sbom = _pin(tmp_path / f"{stem}.sbom.spdx.json", b"exact SBOM")
    manifest = {
        "schema": "emulebb.rust.package/2", "version": version, "channel": channel,
        "origin": "github-actions", "workflow": workflow, "sourceDirty": False, "platform": f"linux-{target}-gnu",
        "target": media.GNU_TARGETS[target], "source": {"emulebbRust": {"commit": source}},
        "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name, "sbomSha256": sbom.digest,
    }
    pin = _pin(tmp_path / (package.path.name + ".manifest.json"), json.dumps(manifest).encode())
    assert media._archive(target, package, pin.digest, source, workflow, channel, signed_gnu_guest=True) == (manifest, pin, sbom)
    with pytest.raises(ValueError, match="exact release archive"):
        media._archive(target, package, pin.digest, source, workflow, channel)
    with pytest.raises(ValueError, match="exact release archive"):
        media._archive(target, package, pin.digest, source, {**workflow, "runAttempt": "1"}, channel, signed_gnu_guest=True)
    faults = [
        {f"gnu_{target}": "false"}, {"platform_profile": "windows-linux"}, {"ref": "b" * 40},
        {"publish_stable": "rust-v0.1.1"}, {"publish_stable": "", "stable_rehearsal": "false"},
    ]
    if branch != "main":
        faults.append({"stable_rehearsal": "false", "publish_stable": f"rust-v{version}"})
    for override in faults:
        event.write_text(json.dumps({"inputs": inputs | override}), encoding="utf-8")
        with pytest.raises(ValueError, match="exact full Rust Stable dispatch"):
            media._gnu_guest_workflow(target, source)
    event.write_text(json.dumps({"inputs": inputs}), encoding="utf-8")
    for name, changed in {
        "GITHUB_REPOSITORY": "example/project", "GITHUB_WORKFLOW_SHA": "b" * 40,
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/ci.yml@{ref}",
        "GNU_RUNTIME_TARGET": "s390x-unknown-linux-gnu", "GITHUB_REF_TYPE": "tag", "GITHUB_ACTIONS": "false",
    }.items():
        with monkeypatch.context() as scoped, pytest.raises(ValueError):
            scoped.setenv(name, changed)
            media._gnu_guest_workflow(target, source)


def test_ibm_z_fixture_seals_native_dependencies_and_the_selected_channel(tmp_path, monkeypatch):
    pytest.importorskip("pycdlib")
    repo = tmp_path / "repo"
    for name in ("manifests", "scripts"):
        (repo / name).mkdir(parents=True)
    debs = tmp_path / "native-debs"
    debs.mkdir()
    tool = _pin(debs / "tool_s390x.deb", b"official tool")
    monkeypatch.setattr(media, "REPO_ROOT", repo)
    _pin(repo / "manifests/portable-s390x-tools.json",
         json.dumps({"debs": {tool.path.name: {"sha256": tool.digest}}}).encode())
    launcher = _pin(repo / "scripts/portable-s390x-guest.py", b"guest launcher")
    contract = _pin(tmp_path / "contract.yaml", b"contract")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    files = media._s390x_template(debs, contract, scratch)
    assert files["run-package.py"] == launcher.path
    assert files["debs/tool_s390x.deb"] == tool.path
    assert "ssh_pwauth: false" in files["user-data"].read_text()
    user_data = files["user-data"].read_bytes()
    assert user_data.index(b"EMULEBB_S390X_TEST_START") < user_data.index(b"/run/emulebb-media/run-package.py")
    assert b"EMULEBB_S390X_TEST_EXIT=" in user_data
    package, manifest, sbom, rust, harness = [
        _pin(tmp_path / name, name.encode()) for name in ("selected.tar.zst", "selected.manifest.json", "selected.sbom.json",
                                                         "rust.tar.gz", "harness.tar.gz")
    ]
    pins = media._rebind("s390x", files, {"runtimePlatform": "s390x"}, package, manifest, sbom, rust, harness,
                         source="a" * 40, harness="b" * 40, archive={"version": "0.1.0", "channel": "nightly"},
                         directory=scratch)
    media._assemble(tmp_path / "fixture.iso", "s390x", files, pins)
    sealed = json.loads(files["inputs.json"].read_bytes())
    assert sealed["channel"] == "nightly"
    assert sealed["files"]["contract.yaml"] == contract.digest
    assert sealed["files"]["release/selected.tar.zst"] == package.digest
    assert "instance-id: emulebb-s390x-aaaaaaaaaaaa-" in files["meta-data"].read_text()
    tool.path.write_bytes(b"changed tool")
    with pytest.raises(ValueError, match="expected SHA-256"):
        media._s390x_template(debs, contract, scratch)
