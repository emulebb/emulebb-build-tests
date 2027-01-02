"""LAN-only IGDv2 service for the controlled IPv4 restart fixture."""

from __future__ import annotations

import select
import socket
import threading
import xml.etree.ElementTree as ET
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer
from uuid import UUID

from . import native_kad_nat as nat

LAN = f"10.64.{nat.TARGET.index}.1"
CLIENT = nat.TARGET.private
# The same synthetic WAN as the Rust scope tests. It exists only on the isolated veth.
WAN = "93.184.216.34"
GROUP = "239.255.255.250"
HTTP_PORT = 49152
LOCATION = f"http://{LAN}:{HTTP_PORT}/root.xml"
DEVICE = "urn:schemas-upnp-org:device:InternetGatewayDevice:2"
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:2"
COMMON = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
TCP_PORTS = range(41327, 41335)
_FOREIGN = ("TCP", 4662)
_LOOKUP = "GetSpecificPortMappingEntry"
_ERRORS = {
    401: "Invalid Action", 402: "Invalid Args", 606: "Action not authorized",
    714: "NoSuchEntryInArray", 718: "ConflictInMappingEntry", 728: "NoPortMapsAvailable",
}


@dataclass(frozen=True)
class _Grant:
    internal: int
    marker: str
    lease: int

    def fields(self) -> dict:
        return dict(NewInternalPort=self.internal, NewInternalClient=CLIENT, NewEnabled=1,
                    NewPortMappingDescription=self.marker, NewLeaseDuration=self.lease)


def _reply(method: str, code: int, fields: dict) -> tuple[int, bytes]:
    if code:
        body = (f'<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>'
                f'<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode>'
                f'<errorDescription>{_ERRORS[code]}</errorDescription></UPnPError></detail></s:Fault>')
    else:
        response = ET.Element(f"u:{method}Response", {"xmlns:u": SERVICE})
        for name, value in fields.items():
            ET.SubElement(response, name).text = str(value)
        body = ET.tostring(response, encoding="unicode", short_empty_elements=False)
    return (500 if code else 200), f'<s:Envelope xmlns:s="{SOAP}"><s:Body>{body}</s:Body></s:Envelope>'.encode()


class IGD:
    """Serialize SOAP, scenario transitions and the corresponding kernel grant changes."""

    wan = WAN

    def __init__(self, update: Callable[[str, int, bool], None]):
        self._update = update
        self._lock = threading.Lock()
        self._uuid = UUID("a45828b1-39bd-4d0b-a5b2-000000000001")
        self._next = TCP_PORTS.start
        self._events: list[dict] = []
        self._grants = {_FOREIGN: _Grant(4662, "other-listener", 0)}
        self._owner = None

    @property
    def events(self) -> list[dict]:
        """Return a detached ordered snapshot, including failed attempts and readbacks."""
        with self._lock:
            return [event.copy() for event in self._events]

    def _record(self, method, protocol="", requested=0, external=0, grant=None, result=0, **extra):
        self._events.append(dict(
            method=method, protocol=protocol, requested=requested, external=external,
            internal=grant.internal if grant else 0, marker=grant.marker if grant else "",
            lease=grant.lease if grant else 0, result=result, uuid=str(self._uuid), **extra,
        ))

    def _remove(self, key: tuple[str, int]) -> None:
        self._update(*key, False)
        del self._grants[key]

    def _expire(self, udp_only: bool) -> None:
        for key in list(self._grants):
            if key != _FOREIGN and (not udp_only or key[0] == "UDP"):
                self._remove(key)
        self._owner = None

    def expire(self, *, udp_only: bool = False) -> None:
        """After a stopped daemon, optionally leave its previous TCP grant occupied."""
        with self._lock:
            self._expire(udp_only)

    def change_router(self) -> None:
        """Change only the device identity and abandon issued grants between boots."""
        with self._lock:
            self._expire(False)
            self._uuid = UUID(int=self._uuid.int + 1)

    def discover(self, packet: bytes) -> bytes | None:
        """Answer the requested device version, preserving the exact ST in the USN."""
        line, _, headers = packet.partition(b"\r\n")
        if line != b"M-SEARCH * HTTP/1.1":
            return None
        request = BytesHeaderParser().parsebytes(headers)
        target = request.get("ST")
        if (request.get("MAN", "").strip('"') != "ssdp:discover"
                or target not in (DEVICE, DEVICE[:-1] + "1", SERVICE, SERVICE[:-1] + "1", "upnp:rootdevice")):
            return None
        with self._lock:
            self._record("M-SEARCH", target=target, location=LOCATION)
            return (f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=60\r\nEXT:\r\nLOCATION: {LOCATION}\r\n"
                    f"SERVER: Linux/1.0 UPnP/1.1 TestIGD/2.0\r\nST: {target}\r\n"
                    f"USN: uuid:{self._uuid}::{target}\r\n\r\n").encode("ascii")

    def description(self) -> bytes:
        with self._lock:
            return f"""<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>1</minor></specVersion>
<device><deviceType>{DEVICE}</deviceType><friendlyName>Restart IGD</friendlyName><UDN>uuid:{self._uuid}</UDN>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:2</deviceType>
<serviceList><service><serviceType>{COMMON}</serviceType><controlURL>/common</controlURL>
<SCPDURL>/common.xml</SCPDURL></service></serviceList>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:2</deviceType>
<serviceList><service><serviceType>{SERVICE}</serviceType><controlURL>/control</controlURL>
<SCPDURL>/wan.xml</SCPDURL></service></serviceList></device></deviceList>
</device></deviceList></device></root>""".encode()

    def soap(self, header: str, payload: bytes) -> tuple[int, bytes]:
        """Require the advertised service and action on both HTTP and SOAP."""
        service, _, method = header.strip('"').partition("#")
        if service != SERVICE or method not in (
            "GetStatusInfo", "GetExternalIPAddress", _LOOKUP, "DeletePortMapping",
            "AddPortMapping", "AddAnyPortMapping",
        ):
            return _reply(method, 401, {})
        try:
            root = ET.fromstring(payload)
            call = root.find(f"{{{SOAP}}}Body/{{{SERVICE}}}{method}")
            if root.tag != f"{{{SOAP}}}Envelope" or call is None:
                return _reply(method, 402, {})
            args = {item.tag: item.text or "" for item in call}
            if len(args) != len(call):
                return _reply(method, 402, {})
            with self._lock:
                if method == "GetStatusInfo":
                    self._record(method)
                    return _reply(method, 0, dict(NewConnectionStatus="Connected", NewLastConnectionError="ERROR_NONE",
                                                 NewUptime=3600))
                if method == "GetExternalIPAddress":
                    self._record(method, address=WAN)
                    return _reply(method, 0, dict(NewExternalIPAddress=WAN))
                return self._mapping(method, args)
        except (ET.ParseError, KeyError, ValueError):
            return _reply(method, 402, {})

    def _mapping(self, method: str, args: dict) -> tuple[int, bytes]:
        protocol, requested = args["NewProtocol"], int(args["NewExternalPort"])
        if protocol not in ("TCP", "UDP") or args.get("NewRemoteHost") or not 0 <= requested <= 65535:
            return _reply(method, 402, {})
        key = protocol, requested
        grant = self._grants.get(key)
        result, fields = 0, {}
        if method in (_LOOKUP, "DeletePortMapping"):
            if not grant:
                result = 714
            elif method == _LOOKUP:
                fields = grant.fields()
            elif key == _FOREIGN or grant.marker != self._owner:
                result = 606
            else:
                self._remove(key)
        else:
            grant = _Grant(int(args["NewInternalPort"]), args["NewPortMappingDescription"],
                           int(args.get("NewLeaseDuration") or 0))
            any_port = method == "AddAnyPortMapping"
            if (args["NewInternalClient"] != CLIENT or args["NewEnabled"] != "1"
                    or grant.internal != (4662 if protocol == "TCP" else 4672)
                    or not grant.marker.startswith("emulebb-") or not 0 <= grant.lease <= 604800
                    or (any_port and (protocol != "TCP" or requested or not grant.lease))):
                result = 402
            elif any_port:
                while self._next in TCP_PORTS and ("TCP", self._next) in self._grants:
                    self._next += 1
                if self._next not in TCP_PORTS:
                    result = 728
                else:
                    key = protocol, self._next
                    fields["NewReservedPort"] = self._next
                    self._next += 1
            elif key in self._grants and not (grant.marker == self._grants[key].marker == self._owner):
                result = 718
            elif requested not in (TCP_PORTS if protocol == "TCP" else (4672,)):
                result = 402
            if not result:
                if key not in self._grants:
                    self._update(*key, True)
                self._grants[key] = grant
                self._owner = grant.marker
        self._record(method, protocol, requested, key[1], grant, result)
        return _reply(method, result, fields)


class _Handler(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", 'text/xml; charset="utf-8"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/root.xml":
            return self.send_error(404)
        self._send(200, self.server.igd.description())

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.path != "/control" or not length.isdecimal() or not 0 < int(length) <= 4096:
            return self.send_error(400)
        self._send(*self.server.igd.soap(self.headers.get("SOAPAction", ""), self.rfile.read(int(length))))


class _Control(TCPServer):
    timeout = 0.25

    def verify_request(self, request, client_address):
        return client_address[0] == CLIENT

    def handle_error(self, request, client_address):
        # WHY: TCPServer normally prints and suppresses failures, including a failed nft update.
        raise


def bind(owned: ExitStack, router: nat.Namespace, igd: IGD) -> tuple[_Control, socket.socket]:
    """Enter the verified router only on the dedicated service thread."""
    from .buddy_keepalive import _join_client

    _join_client(router)
    http = owned.enter_context(_Control((LAN, HTTP_PORT), _Handler))
    http.igd = igd
    ssdp = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    ssdp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lan\0")
    ssdp.bind((GROUP, 1900))
    ssdp.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(LAN))
    return http, ssdp


def serve(http: _Control, ssdp: socket.socket, stop: threading.Event) -> None:
    """Serve the single owned client, without a host listener or request threads."""
    while not stop.is_set():
        for ready in select.select([http, ssdp], [], [], 0.1)[0]:
            if ready is http:
                http.handle_request()
            else:
                packet, peer = ssdp.recvfrom(4096)
                if peer[0] == CLIENT and (reply := http.igd.discover(packet)):
                    ssdp.sendto(reply, peer)
