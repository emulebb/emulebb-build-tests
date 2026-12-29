"""Admission boundaries for reusing signed local ARMv7 media without a live guest."""

from hashlib import sha256
import json
from pathlib import Path
import stat
import sys

import pytest

from emule_test_harness import armv7_local_resource as campaign


def pins(tmp_path):
    output, volume = tmp_path / "output", tmp_path / "volume"
    output.mkdir()
    volume.mkdir()
    document = {"schema": campaign.SCHEMA}
    for key in (*campaign.TOOLS, *campaign.MEDIA):
        root = volume if key in {"kernel", "local-profile-base"} else output
        (root / key).write_bytes(key.encode())
        document[key] = [key, sha256(key.encode()).hexdigest()]
    base = volume / "local-profile-base"
    base.chmod(stat.S_IREAD)
    return output, volume, document


@pytest.mark.parametrize("fault", ["missing", "unknown", "changed", "outside", "absolute", "writable", "type"])
def test_verify_every_local_pin_and_require_a_pristine_base(tmp_path, fault):
    output, volume, document = pins(tmp_path)
    select = lambda: campaign.select(document, output=output, volume=volume)
    assert set(select()) == {*campaign.TOOLS, *campaign.MEDIA}
    if fault == "missing":
        del document["signed-boot"]
    elif fault == "unknown":
        document["firmware"] = document["kernel"]
    elif fault == "changed":
        document["qemu-img"][1] = "0" * 64
    elif fault == "outside":
        document["signed-boot"] = ["../volume/kernel", document["kernel"][1]]
    elif fault == "absolute":
        document["kernel"][0] = str(volume / "kernel")
    elif fault == "writable":
        (volume / "local-profile-base").chmod(stat.S_IWRITE | stat.S_IREAD)
    else:
        document["qemu"] = "not a pair"
    with pytest.raises(ValueError):
        select()


def contract_input(monkeypatch, root, revision="a" * 40, content=b"contract bytes"):
    (root / "tools").mkdir()
    (root / "tools/ci-toolchain.json").write_text(json.dumps({
        "inputs": {"emulebb-tooling": revision}, "openapi_sha256": sha256(b"contract bytes").hexdigest(),
    }))

    def cat_file(command, *, cwd, stdout, check):
        expected = "a" * 40 + ":docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
        assert command == ["git", "cat-file", "blob", expected] and cwd == root and check
        stdout.write(content)

    monkeypatch.setattr(campaign.subprocess, "run", cat_file)


@pytest.mark.parametrize("fault", ["moved", "hash"])
def test_refuse_a_floating_ref_or_mismatched_contract(monkeypatch, tmp_path, fault):
    contract_input(monkeypatch, tmp_path, "main" if fault == "moved" else "a" * 40, b"wrong revision")
    with pytest.raises(ValueError, match="immutable|SHA-256"):
        campaign.source_contract(tmp_path, tmp_path, tmp_path)


@pytest.mark.parametrize("preflight", [True, False])
def test_prepare_replay_reuses_the_guest_proof_and_lease(monkeypatch, tmp_path, preflight):
    from contextlib import nullcontext

    output, volume, document = pins(tmp_path)
    base = tmp_path / "source"
    base.mkdir()
    for path in ("emule_workspace/release_assets/linux-ports/armv7-rootfs-package-lock.json",
                 "emule_workspace/release_assets/linux-ports/armv7-smoke-dependency-lock.json",
                 "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"):
        (base / path).parent.mkdir(parents=True, exist_ok=True)
        (base / path).write_bytes(b"pinned")
    contract_input(monkeypatch, base)
    inputs, package = output / "pins.json", output / "package"
    inputs.write_text(json.dumps(document))
    package.write_bytes(b"abc")
    report = output / "reports/armv7-local/armv7-trial"
    report.mkdir(parents=True)
    leases, calls = [], []

    def lease(directory, *, read_only=False):
        assert directory == volume
        leases.append(read_only)
        return nullcontext()

    def invoke(module, command):
        calls.append((module, "--preflight" in command))
        field = lambda name: command[command.index("--" + name) + 1]
        if module == "armv7_package_media":
            assert field("mode") == "regression-256-overlap"
            assert field("local-profile-base") == str(volume / "local-profile-base")
            assert Path(field("contract")).read_bytes() == b"contract bytes"
            assert Path(field("workstream-contract")).read_bytes() == b"pinned"
            assert Path(field("output")).parent == volume / "emulebb-lab/runs/armv7-trial"
            Path(field("receipt")).write_text(json.dumps({
                "initramfsSha256": "e" * 64, "openApiSha256": sha256(b"contract bytes").hexdigest(),
                "members": {"workstream-openapi.yaml": sha256(b"pinned").hexdigest()},
            }))
        else:
            assert field("local-armv7-overlap-regression-receipt") == str(report / "media.json")
            if "--preflight" not in command:
                path = Path(field("output-dir"))
                path.mkdir()
                (path / "resource-regression.json").write_text(json.dumps({
                    "hostLifecycleVerified": True, "mediaReceiptSha256": campaign.file_sha256(report / "media.json"),
                    "campaign": {"workstreamOpenApiSha256": sha256(b"pinned").hexdigest()},
                }))

    checked = []
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(campaign, "get_required_emule_workspace_root", lambda: base)
    monkeypatch.setattr(campaign, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(campaign, "configured_volume", lambda required: volume)
    monkeypatch.setattr(campaign, "load_inventory", lambda workspace: {})
    monkeypatch.setattr(campaign, "workload_volume", lambda *args: ("disk", volume))
    monkeypatch.setattr(campaign, "mechanical_volume_lease", lease)
    monkeypatch.setattr(campaign, "_archive", lambda *args: None)
    monkeypatch.setattr(campaign, "_capsule", lambda repo, commit, dest, scratch: dest.write_text(commit))
    monkeypatch.setattr(campaign, "invoke", invoke)
    monkeypatch.setattr(campaign, "require_regression", lambda result, proof: checked.append(result))
    monkeypatch.setattr(sys, "argv", ["run", "--inputs", str(inputs), campaign.file_sha256(inputs),
        "--package", str(package), campaign.file_sha256(package), "--manifest-sha256", "c" * 64,
        "--source-sha", "d" * 40, "--harness-sha", "e" * 40, "--run-id", "armv7-trial",
        "--rust", str(base), "--builder", str(base), "--tooling", str(base),
        *(["--preflight"] if preflight else [])])
    campaign.main()
    assert leases == [True, False]
    precheck = json.loads((report / "preflight.json").read_bytes())
    assert precheck["openApiToolingRevision"] == "a" * 40
    assert precheck["openApiSha256"] == sha256(b"contract bytes").hexdigest()
    assert precheck["workstreamOpenApiSha256"] == sha256(b"pinned").hexdigest()
    expected = [("armv7_package_media", False), ("portable_guest_replay", True)]
    if not preflight:
        expected.append(("portable_guest_replay", False))
    assert calls == expected
    assert len(checked) == int(not preflight)
