"""Exercise the native link handoff and the login transcript without starting a network."""

import hashlib
import socket
from contextlib import ExitStack, nullcontext
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from emule_test_harness import port_restart_reader as fixture

ENDPOINT = (fixture.igd.WAN, 41327)


@pytest.fixture(scope="module")
def dtt():
    return fixture.load_script_module("test_port_restart_transfer", "deterministic-two-client-transfer.py")


@pytest.fixture
def reader(tmp_path, monkeypatch, dtt):
    monkeypatch.setattr(fixture, "load_script_module", lambda *args: dtt)
    native = SimpleNamespace(identity=SimpleNamespace(key="amule", nick="Reader"), available=True,
                             executable=tmp_path / "amuled", control_executable=tmp_path / "amulecmd",
                             build_receipt={"revision": "a" * 40})
    share = tmp_path / "share"
    share.mkdir()
    return fixture.CachedReader(native, tmp_path, share)


def _server(identity, address=fixture.ADDRESS, port=fixture.nat.READER.tcp):
    payload = fixture.wire.encode_login_request(user_hash=identity, tcp_port=port, nickname="Reader")
    stream = MagicMock()
    stream.recv = BytesIO(fixture.wire.encode_frame(fixture.wire.OP_LOGINREQUEST, payload)).read
    stream.getpeername.return_value = (address, 61001)
    server = Mock()
    server.accept.return_value = (stream, stream.getpeername())
    return server, stream


@pytest.mark.parametrize("fault", ["identity", "address", "port"])
def test_login_is_tied_to_the_original_reader(reader, fault):
    server, _ = _server(bytes(16) if fault == "identity" else reader.identity,
                        "192.0.2.91" if fault == "address" else fixture.ADDRESS,
                        5555 if fault == "port" else fixture.nat.READER.tcp)
    with ExitStack() as sockets, pytest.raises((ValueError, fixture.wire.Ed2kWireError)):
        fixture._login(server, sockets, reader.identity)


@pytest.fixture
def private_reader(reader, monkeypatch, tmp_path):
    """Replace only process, socket and completion boundaries. Use the real profile and login adapters."""
    monkeypatch.setattr(fixture, "_require_guest", lambda profiles: None)
    streams = []

    def listen(endpoint):
        assert endpoint == fixture._SERVER
        server, stream = _server(reader.identity)
        streams.append(stream)
        return nullcontext(server)

    monkeypatch.setattr(fixture, "socket", SimpleNamespace(
        create_server=listen, inet_aton=socket.inet_aton, AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM,
        socket=lambda *_: nullcontext(Mock()),
    ))

    def launch(executable, config, *, command_prefix):
        assert executable == reader.native.executable and config == reader.config
        assert command_prefix == (*fixture.nat.CLIENT_COMMAND, "env", f"HOME={config}", f"TMPDIR={config}")
        settings = fixture.amule_client.profile_snapshot(config)
        assert settings["eMule.ConnectToKad"] == "0" and settings["eMule.ConnectToED2K"] == "1"
        assert settings["eMule.Address"] == fixture.ADDRESS
        assert reader.dtt.native_network_user_hash(config, "amule") == reader.identity

    def deliver(path, *, expected_size, expected_sha256, timeout_seconds):
        data = (tmp_path / "share" / path.name).read_bytes()
        assert expected_size == len(data) == 4096 and expected_sha256 == hashlib.sha256(data).hexdigest()
        digest = fixture._md4_digest(data).hex().upper()
        assert reader.queue.read_text(encoding="ascii") == (
            f"ed2k://|file|{path.name}|4096|{digest}|/|sources,{ENDPOINT[0]}:{ENDPOINT[1]}|/\n"
        )
        reader.queue.unlink()
        path.write_bytes(data)

    def stop(_app, control, **kwargs):
        assert isinstance(control, fixture.amule_client.NamespaceControl)
        assert not reader.queue.exists()
        return {"return_code": 0, "already_exited": False}

    monkeypatch.setattr(fixture.amule_client, "launch_daemon", launch)
    monkeypatch.setattr(fixture.amule_client, "wait_for_control", Mock())
    monkeypatch.setattr(fixture.amule_client, "shutdown_daemon", stop)
    monkeypatch.setattr(reader.dtt, "wait_for_completed_file", deliver)
    return reader, streams


def test_one_native_link_is_staged_before_each_return(private_reader, tmp_path):
    reader, streams = private_reader
    assert len(list((tmp_path / "share").iterdir())) == 3
    rows = [reader.transfer(boot, ENDPOINT) for boot in ("cold", "clean", "abrupt")]
    assert [row["queuedBeforeBoot"] for row in rows] == [False, True, True]
    assert [row["nextLinkSha256"] for row in rows[:-1]] == [row["linkSha256"] for row in rows[1:]]
    assert len({row["fileHash"] for row in rows}) == len({row["sha256"] for row in rows}) == 3
    assert not reader.queue.exists()
    for stream, row in zip(streams, rows, strict=True):
        assert row["readerHash"] == reader.identity.hex() and row["destination"] == list(ENDPOINT)
        assert row["sourceReplies"] == row["exitCode"] == 0 and row["verifiedBytes"] == 4096
        stream.sendall.assert_called_once_with(fixture.wire.encode_frame(
            fixture.wire.OP_IDCHANGE, socket.inet_aton(fixture.ADDRESS) + bytes(4),
        ))
    with pytest.raises(ValueError, match="boot order"):
        reader.transfer("abrupt", ENDPOINT)


@pytest.mark.parametrize("fault", ["order", "port", "missing", "extra", "partial", "completed"])
def test_reject_fresh_routes_or_existing_payloads_before_launch(private_reader, fault):
    reader, streams = private_reader
    reader.transfer("cold", ENDPOINT)
    if fault == "missing":
        reader.queue.unlink()
    elif fault == "extra":
        reader.queue.write_bytes(reader.queue.read_bytes() * 2)
    elif fault == "partial":
        (reader.profile["temp_dir"] / "001.part.met").touch()
    elif fault == "completed":
        (reader.profile["incoming_dir"] / "return-clean.bin").write_bytes(reader.blocks["clean"][1])
    with pytest.raises(ValueError):
        reader.transfer("abrupt" if fault == "order" else "clean",
                        (ENDPOINT[0], ENDPOINT[1] + 1) if fault == "port" else ENDPOINT)
    assert len(streams) == 1


@pytest.mark.parametrize("fault", ["short", "wrong", "unconsumed", "exit"])
def test_incomplete_transfer_never_queues_a_return(private_reader, monkeypatch, fault):
    reader, _ = private_reader

    def incomplete(path, **kwargs):
        if fault != "unconsumed":
            reader.queue.unlink()
        data = reader.blocks["cold"][1]
        path.write_bytes(data[:-1] if fault == "short" else bytes(len(data)) if fault == "wrong" else data)

    monkeypatch.setattr(reader.dtt, "wait_for_completed_file", incomplete)
    monkeypatch.setattr(fixture.amule_client, "shutdown_daemon",
                        Mock(return_value={"return_code": int(fault == "exit"), "already_exited": False}))
    with pytest.raises(RuntimeError if fault == "exit" else ValueError):
        reader.transfer("cold", ENDPOINT)
    assert reader.index == 0
