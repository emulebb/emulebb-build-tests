"""Exercise the restart IGD contract without opening sockets or creating namespaces."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from contextlib import ExitStack
from ipaddress import IPv4Address
from unittest.mock import Mock, call
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import pytest

from emule_test_harness import native_kad_nat as nat, port_restart_gateway as gateway, port_restart_igd as igd

LOOKUP = "GetSpecificPortMappingEntry"
ADD, ANY, DELETE = "AddPortMapping", "AddAnyPortMapping", "DeletePortMapping"
ALIASES = (nat.RELAY, "10.66.0.2", "192.0.2.91")


def _soap(device, method, port=None, *, protocol="TCP", owner="emulebb-first", error=0, **overrides):
    fields = {}
    if port is not None:
        fields.update(NewRemoteHost="", NewExternalPort=port, NewProtocol=protocol)
    if method in (ADD, ANY):
        fields.update(NewInternalPort=4662 if protocol == "TCP" else 4672, NewInternalClient=igd.CLIENT,
                      NewPortMappingDescription=owner, NewEnabled=1, NewLeaseDuration=3600 if method == ANY else 0)
    fields.update(overrides)
    args = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
    payload = (f'<s:Envelope xmlns:s="{igd.SOAP}"><s:Body><u:{method} xmlns:u="{igd.SERVICE}">'
               f'{args}</u:{method}></s:Body></s:Envelope>').encode()
    status, response = device.soap(f'"{igd.SERVICE}#{method}"', payload)
    assert status == (500 if error else 200)
    body = ET.fromstring(response).find(f"{{{igd.SOAP}}}Body")
    if error:
        assert body.findtext(".//{*}errorCode") == str(error)
    else:
        assert body[0].tag == f"{{{igd.SERVICE}}}{method}Response"
        return {field.tag: field.text for field in body[0]}


@pytest.mark.parametrize("target", [igd.DEVICE, igd.DEVICE[:-1] + "1", igd.SERVICE, "upnp:rootdevice"])
def test_ssdp_identifies_the_selected_igd_on_one_numeric_authority(target):
    device = igd.IGD(Mock())
    request = (f'M-SEARCH * HTTP/1.1\r\nHOST: {igd.GROUP}:1900\r\nMAN: "ssdp:discover"\r\n'
               f'MX: 1\r\nST: {target}\r\n\r\n').encode()
    assert device.discover(request.replace(target.encode(), b"unrelated")) is None
    before = None
    for _ in range(2):
        reply = device.discover(request).decode("ascii")
        event = device.events[-1]
        uuid = event["uuid"]
        assert UUID(uuid).version == 4 and uuid != before
        assert event["method"] == "M-SEARCH" and event["target"] == target
        assert f"\r\nST: {target}\r\nUSN: uuid:{uuid}::{target}\r\n" in reply
        assert f"\r\nLOCATION: {igd.LOCATION}\r\n" in reply
        root = ET.fromstring(device.description())
        assert root.findtext(".//{*}UDN") == f"uuid:{uuid}"
        controls = {s.findtext("{*}serviceType"): s.findtext("{*}controlURL") for s in root.findall(".//{*}service")}
        assert controls == {igd.COMMON: "/common", igd.SERVICE: "/control"}
        for path in controls.values():
            assert urlsplit(urljoin(igd.LOCATION, path)).netloc == f"{igd.LAN}:{igd.HTTP_PORT}"
        assert _soap(device, "GetStatusInfo")["NewConnectionStatus"] == "Connected"
        assert _soap(device, "GetExternalIPAddress")["NewExternalIPAddress"] == device.wan
        assert IPv4Address(device.wan).is_global
        before = uuid
        device.change_router()


def test_grants_are_fresh_and_read_back_and_never_replace_the_foreign_entry():
    connection = Mock()
    device = gateway.Gateway(connection)
    foreign = _soap(device, LOOKUP, 4662)
    assert foreign["NewPortMappingDescription"] == "other-listener"
    _soap(device, DELETE, 4662, error=606)
    _soap(device, ADD, 4662, error=718)
    assert _soap(device, ANY, 0) == {"NewReservedPort": "41327"}
    event = device.events[-1]
    assert event["requested"] == 0 and event["external"] == 41327
    event["marker"] = "mutated"
    assert device.events[-1]["marker"] == "emulebb-first"
    assert _soap(device, LOOKUP, 41327) == {
        "NewInternalClient": nat.TARGET.private, "NewInternalPort": "4662", "NewEnabled": "1",
        "NewPortMappingDescription": "emulebb-first", "NewLeaseDuration": "3600",
    }
    _soap(device, ADD, 41327, NewLeaseDuration=120)
    assert _soap(device, LOOKUP, 41327)["NewLeaseDuration"] == "120"
    _soap(device, DELETE, 41327)
    assert device.events[-1]["internal"] == 4662 and device.events[-1]["marker"] == "emulebb-first"
    _soap(device, LOOKUP, 41327, error=714)
    _soap(device, ADD, 41327, owner="emulebb-next")
    assert _soap(device, LOOKUP, 41327)["NewPortMappingDescription"] == "emulebb-next"
    device.expire()
    assert _soap(device, LOOKUP, 4662) == foreign
    _soap(device, LOOKUP, 41327, error=714)
    assert connection.router.run.call_args_list == [
        call("nft", verb, "element", "ip", "buddy", "tcp_grants", "{", "41327", "}")
        for verb in ("add", "delete", "add", "delete")
    ]


def test_abandoned_tcp_port_remains_occupied_while_udp_can_be_acquired_again():
    update = Mock()
    device = igd.IGD(update)
    _soap(device, ANY, 0)
    _soap(device, ADD, 4672, protocol="UDP")
    first = device.events[-1]["uuid"]
    device.change_router()
    _soap(device, LOOKUP, 41327, error=714)
    _soap(device, LOOKUP, 4672, protocol="UDP", error=714)
    assert _soap(device, ANY, 0, owner="emulebb-second") == {"NewReservedPort": "41328"}
    assert device.events[-1]["uuid"] != first
    _soap(device, ADD, 4672, protocol="UDP", owner="emulebb-second")
    device.expire(udp_only=True)
    update.reset_mock()
    _soap(device, LOOKUP, 4672, protocol="UDP", error=714)
    assert _soap(device, LOOKUP, 41328)["NewPortMappingDescription"] == "emulebb-second"
    _soap(device, ADD, 41328, owner="emulebb-third", error=718)
    _soap(device, DELETE, 41328, error=606)
    update.assert_not_called()
    assert _soap(device, ANY, 0, owner="emulebb-third") == {"NewReservedPort": "41329"}
    _soap(device, ADD, 4672, protocol="UDP", owner="emulebb-third")
    assert _soap(device, LOOKUP, 4672, protocol="UDP")["NewInternalPort"] == "4672"
    _soap(device, DELETE, 41329)
    _soap(device, DELETE, 4672, protocol="UDP")
    device.expire()
    assert update.call_args_list == [
        call("TCP", 41329, True), call("UDP", 4672, True), call("TCP", 41329, False),
        call("UDP", 4672, False), call("TCP", 41328, False),
    ]


@pytest.mark.parametrize("override", [
    {"NewInternalClient": nat.RELAY}, {"NewInternalPort": 4672}, {"NewExternalPort": 41327},
    {"NewRemoteHost": nat.RELAY}, {"NewProtocol": "UDP"}, {"NewEnabled": 0},
    {"NewLeaseDuration": 0}, {"NewLeaseDuration": 604801}, {"NewPortMappingDescription": "other"},
])
def test_out_of_scope_reservations_never_create_kernel_forwards(override):
    update = Mock()
    device = igd.IGD(update)
    _soap(device, ANY, 0, error=402, **override)
    update.assert_not_called()
    assert _soap(device, ANY, 0) == {"NewReservedPort": "41327"}


def test_no_successful_receipt_on_kernel_failure():
    device = igd.IGD(Mock(side_effect=RuntimeError("nft failed")))
    with pytest.raises(RuntimeError, match="nft failed"):
        _soap(device, ADD, 41327)
    assert not device.events
    _soap(device, LOOKUP, 41327, error=714)


def test_only_private_bridge_can_install_the_wan_and_start_lan_services(monkeypatch, tmp_path):
    bridge = Mock(side_effect=RuntimeError("isolation missing"))
    client, router = Mock(identity="client"), Mock(identity="router")
    connection = nat.Connection(nat.TARGET, router, client)
    connect = Mock(return_value=connection)
    command, check = Mock(), Mock()
    monkeypatch.setattr(nat, "_open_private_bridge", bridge)
    monkeypatch.setattr(nat, "_connect", connect)
    monkeypatch.setattr(nat, "_command", command)
    monkeypatch.setattr(nat, "_check_routes", check)
    monkeypatch.setattr(igd, "bind", Mock(return_value=(None, None)))
    monkeypatch.setattr(igd, "serve", lambda http, ssdp, stop: stop.wait(1))
    parent = ("uts", "net", "user", "mnt")
    with ExitStack() as owned:
        with pytest.raises(RuntimeError, match="isolation"):
            gateway.open_gateway(owned, parent, profiles=tmp_path, aliases=ALIASES)
        connect.assert_not_called()
        command.assert_not_called()
        igd.bind.assert_not_called()
        bridge.side_effect = None
        device = gateway.open_gateway(owned, parent, profiles=tmp_path, aliases=ALIASES)
        connect.assert_called_once_with(owned, nat.TARGET, False)
        igd.bind.assert_called_once_with(owned, router, device)
        assert device.connection is connection
    command.assert_called_once_with("ip", "route", "add", igd.WAN + "/32", "dev", "lab", "src", nat.RELAY)
    router.ip.assert_any_call("addr", "add", igd.WAN + "/32", "dev", "wan")
    router.ip.assert_any_call("addr", "del", nat.TARGET.outside + "/32", "dev", "wan")
    client.ip.assert_called_once_with("route", "add", igd.GROUP + "/32", "dev", "client", "src", igd.CLIENT)
    assert check.call_args_list == [call(router), call(client), call(None)]


def test_native_translation_cannot_use_the_scripted_reader_counters():
    native = "192.0.2.92"
    assert f"ip saddr {native} " not in gateway._rules(ALIASES)
    for address in (gateway.READER, nat.RELAY, native):
        with pytest.raises(ValueError, match="separate private address"):
            gateway._rules(ALIASES, address)
    rules = gateway._rules((*ALIASES, native), native)
    for address, prefix in ((native, "native_"), (gateway.READER, "")):
        for port in igd.TCP_PORTS:
            assert f"ip saddr {address} tcp dport {port} counter name tcp_{prefix}wan_in_{port}\n" in rules
            reply = f"ip daddr {address} tcp sport {port} ct status dnat counter name tcp_{prefix}wan_out_{port}"
            assert reply + "\n" in rules
        assert f"ip saddr {address} counter name tcp_{prefix}lan_in\n" in rules
        assert f"ip daddr {address} counter name tcp_{prefix}lan_out\n" in rules


def test_kernel_evidence_is_bound_to_the_two_edges_and_only_current_grants():
    with pytest.raises(ValueError):
        gateway._rules((*ALIASES, igd.WAN))
    rules = gateway._rules(ALIASES)
    assert "flush" not in rules and "0.0.0.0/0" not in rules
    assert "type filter hook forward priority filter; policy drop;" in rules
    assert f'ip daddr {igd.WAN} tcp dport @tcp_grants dnat to {igd.CLIENT}:4662' in rules
    assert f'ip daddr {igd.WAN} udp dport @udp_grants dnat to {igd.CLIENT}:4672' in rules
    assert f"udp sport 4672 snat to {igd.WAN}:4672" in rules
    assert "tcp dport 4662 ct status dnat ct original proto-dst @tcp_grants" in rules
    assert f"ip saddr {gateway.READER} tcp dport 41327 counter name tcp_wan_in_41327" in rules
    assert f"ip daddr {gateway.READER} counter name tcp_lan_out" in rules
    assert rules.index("counter name tcp_wan_in_41327") < rules.index("dnat to") < rules.index("counter name tcp_lan_in")
    assert rules.index("counter name tcp_lan_out") < rules.index("snat to") < rules.index("counter name tcp_wan_out_41327")
    connection = Mock()
    connection.counters.return_value = {k: {"packets": 1, "bytes": 60} for k in gateway._COUNTERS}
    device = gateway.Gateway(connection)
    assert device.counters()["tcp_wan_out_41327"] == 60
    connection.counters.return_value["tcp_lan_in"]["packets"] = True
    with pytest.raises(ValueError, match="counters"):
        device.counters()
