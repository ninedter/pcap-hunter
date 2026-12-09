import socket
import sys
from unittest.mock import MagicMock, call, patch

import pytest

from app.utils.common import is_public_ipv4, make_slug, uniq_sorted


def test_is_public_ipv4():
    assert is_public_ipv4("8.8.8.8") is True
    assert is_public_ipv4("192.168.1.1") is False
    assert is_public_ipv4("10.0.0.1") is False
    assert is_public_ipv4("127.0.0.1") is False
    assert is_public_ipv4("invalid") is False
    assert is_public_ipv4(None) is False


def test_make_slug():
    assert make_slug("Hello World") == "hello_world"
    assert make_slug("  Test  ") == "__test__"
    assert make_slug("Foo_Bar") == "foo_bar"


def test_uniq_sorted():
    assert uniq_sorted([3, 1, 2, 1]) == [1, 2, 3]


def test_filter_flows_by_ips():
    from app.utils.common import filter_flows_by_ips

    flows = [
        {"src": "1.1.1.1", "dst": "2.2.2.2"},
        {"src": "3.3.3.3", "dst": "4.4.4.4"},
        {"src": "1.1.1.1", "dst": "5.5.5.5"},
    ]

    # Test empty selection (return all)
    assert len(filter_flows_by_ips(flows, set())) == 3

    # Test selection
    selected = {"1.1.1.1"}
    filtered = filter_flows_by_ips(flows, selected)
    assert len(filtered) == 2
    assert filtered[0]["dst"] == "2.2.2.2"
    assert filtered[1]["dst"] == "5.5.5.5"

    # Test no match
    assert len(filter_flows_by_ips(flows, {"9.9.9.9"})) == 0
    assert uniq_sorted([]) == []
    assert uniq_sorted(None) == []


def test_resolve_ip():
    import socket

    from app.utils.common import resolve_ip

    # Test success
    with patch("socket.gethostbyaddr", return_value=("google-public-dns-a.google.com", [], ["8.8.8.8"])):
        assert resolve_ip("8.8.8.8") == "google-public-dns-a.google.com"

    # Test failure
    with patch("socket.gethostbyaddr", side_effect=socket.herror("Host not found")):
        assert resolve_ip("1.2.3.4") is None


def test_get_whois_info_uses_direct_sockets_with_ambient_proxy_configured(monkeypatch):
    from app.utils.common import get_whois_info

    monkeypatch.setenv("SOCKS", "proxy.example:1080")
    proxy = MagicMock()
    proxy.socksocket.side_effect = OSError("the test has no proxy")
    monkeypatch.setitem(sys.modules, "socks", proxy)
    public = {"whois.iana.org": "8.8.8.8", "whois.verisign-grs.com": "1.1.1.1", "whois.registrar.example": "9.9.9.9"}
    dns = MagicMock(
        side_effect=lambda host, port, *_: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public[host], port))]
    )
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    iana = MagicMock()
    iana.recv.side_effect = [b"whois: whois.verisign-grs.com\n", b""]
    registry = MagicMock()
    registry.recv.side_effect = [b"Domain Name: EXAMPLE.COM\r\nRegistrar: Example Registrar\r\n", b""]
    make_socket = MagicMock(side_effect=[iana, registry])
    monkeypatch.setattr(socket, "socket", make_socket)

    info = get_whois_info("example.com")

    assert isinstance(info, dict)
    assert info["domain_name"].lower() == "example.com"
    assert "Example Registrar" in info.text
    assert make_socket.call_args_list == [call(socket.AF_INET, socket.SOCK_STREAM)] * 2
    iana.connect.assert_called_once_with(("8.8.8.8", 43))
    registry.connect.assert_called_once_with(("1.1.1.1", 43))
    registry.sendall.assert_called_once_with(b"example.com\r\n")
    registry.close.assert_called_once()
    assert dns.call_count == make_socket.call_count
    proxy.socksocket.assert_not_called()


def test_get_whois_info_handles_direct_socket_error(monkeypatch):
    from app.utils.common import get_whois_info

    monkeypatch.delenv("SOCKS", raising=False)
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 43))]
    )
    monkeypatch.setattr(socket, "socket", MagicMock(side_effect=OSError("lookup failed")))

    assert "WHOIS lookup failed" in get_whois_info("example.com")


@pytest.mark.parametrize("registrar_times_out", [False, True])
def test_whois_keeps_registry_fields_when_registrar_lookup_fails(monkeypatch, registrar_times_out):
    from app.utils.common import get_whois_info

    monkeypatch.setenv("SOCKS", "proxy.example:1080")
    proxy = MagicMock()
    monkeypatch.setitem(sys.modules, "socks", proxy)
    public = {"whois.iana.org": "8.8.8.8", "whois.verisign-grs.com": "1.1.1.1", "whois.registrar.example": "9.9.9.9"}
    dns = MagicMock(
        side_effect=lambda host, port, *_: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public[host], port))]
    )
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    iana = MagicMock()
    iana.recv.side_effect = [b"whois: whois.verisign-grs.com\n", b""]
    registry = MagicMock()
    registry.recv.side_effect = [
        b"Domain Name: EXAMPLE.COM\r\nRegistrar WHOIS Server: whois.registrar.example\r\n"
        b"Registrar: Example Registrar\r\nCreation Date: 1995-08-14T04:00:00Z\r\n",
        b"",
    ]
    registrar = MagicMock()
    registrar.recv.side_effect = (
        [TimeoutError("registrar response timed out")]
        if registrar_times_out
        else [b"Registrant Organization: Example Organization\r\n", b""]
    )
    make_socket = MagicMock(side_effect=[iana, registry, registrar])
    monkeypatch.setattr(socket, "socket", make_socket)

    info = get_whois_info("example.com")

    assert info["registrar"] == "Example Registrar"
    assert info["creation_date"].isoformat().startswith("1995-08-14T04:00:00")
    if registrar_times_out:
        assert info["registrar_lookup_status"] == "failed"
        assert "registrar response timed out" not in info.text
    else:
        assert "registrar_lookup_status" not in info
        assert info["org"] == "Example Organization"
    assert make_socket.call_args_list == [call(socket.AF_INET, socket.SOCK_STREAM)] * 3
    registrar.connect.assert_called_once_with(("9.9.9.9", 43))
    registrar.close.assert_called_once()
    assert dns.call_count == make_socket.call_count
    proxy.socksocket.assert_not_called()


def test_rdap_allows_a_trusted_registry_referral():
    from requests import Response, Session

    from app.utils.common import get_whois_info

    redirect = Response()
    redirect.status_code = 302
    redirect.headers["Location"] = "https://rdap.apnic.net/ip/1.1.1.1"
    record = MagicMock(status_code=200, is_redirect=False)
    record.json.return_value = {"handle": "TEST-APNIC", "name": "Example network"}
    with (
        Session() as session,
        patch.object(session, "get", side_effect=[redirect, record]) as get,
        patch("app.security.opsec.hardened_session", return_value=session),
    ):
        info = get_whois_info("1.1.1.1")

    assert info["domain_name"] == "TEST-APNIC"
    assert [call.args[0] for call in get.call_args_list] == [
        "https://rdap.arin.net/registry/ip/1.1.1.1",
        "https://rdap.apnic.net/ip/1.1.1.1",
    ]
    assert all(call.kwargs["allow_redirects"] is False for call in get.call_args_list)


@pytest.mark.parametrize(
    "destination",
    [
        "https://untrusted.example/ip/1.1.1.1",
        "http://rdap.apnic.net/ip/1.1.1.1",
        "https://user@rdap.apnic.net/ip/1.1.1.1",
    ],
)
def test_rdap_rejects_a_referral_outside_trusted_https_origins(destination):
    from requests import Response, Session

    from app.utils.common import get_whois_info

    redirect = Response()
    redirect.status_code = 302
    redirect.headers["Location"] = destination
    with (
        Session() as session,
        patch.object(session, "get", return_value=redirect) as get,
        patch("app.security.opsec.hardened_session", return_value=session),
    ):
        info = get_whois_info("1.1.1.1")

    assert "untrusted RDAP referral" in info
    get.assert_called_once_with("https://rdap.arin.net/registry/ip/1.1.1.1", allow_redirects=False)


def test_rdap_caps_trusted_referrals_and_ignores_proxy_environment(monkeypatch):
    from requests import Response
    from requests.adapters import HTTPAdapter

    from app.utils.common import get_whois_info

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("NO_PROXY", "")
    sends = []

    def send(_adapter, request, **kwargs):
        sends.append(request.url)
        assert not kwargs["proxies"]
        response = Response()
        response.url = request.url
        response.request = request
        response.status_code = 302
        response.headers["Location"] = "https://rdap.apnic.net/ip/1.1.1.1"
        response._content = b""
        response._content_consumed = True
        return response

    monkeypatch.setattr(HTTPAdapter, "send", send)
    info = get_whois_info("1.1.1.1")

    assert "too many RDAP referrals" in info
    assert sends == ["https://rdap.arin.net/registry/ip/1.1.1.1", *(["https://rdap.apnic.net/ip/1.1.1.1"] * 3)]


def test_filter_flows_by_protocol():
    from app.utils.common import filter_flows_by_protocol

    flows = [
        {"proto": "HTTP", "count": 10},
        {"proto": "DNS", "count": 5},
        {"proto": "HTTP", "count": 2},
        {"proto": "SSH", "count": 1},
    ]

    # Test empty selection (return all)
    assert len(filter_flows_by_protocol(flows, set())) == 4

    # Test selection
    filtered = filter_flows_by_protocol(flows, {"HTTP"})
    assert len(filtered) == 2
    assert all(f["proto"] == "HTTP" for f in filtered)

    # Test multiple
    filtered = filter_flows_by_protocol(flows, {"HTTP", "SSH"})
    assert len(filtered) == 3

    # Test no match
    assert len(filter_flows_by_protocol(flows, {"FTP"})) == 0


def test_filter_flows_by_time():
    from app.utils.common import filter_flows_by_time

    flows = [
        {"pkt_times": [100, 105], "id": 1},
        {"pkt_times": [200, 210], "id": 2},
        {"pkt_times": [300, 305], "id": 3},
        {"pkt_times": [], "id": 4},  # No times
    ]

    # Test range covering all
    filtered = filter_flows_by_time(flows, 0, 400)
    assert len(filtered) == 3  # id 4 excluded

    # Test range covering some
    filtered = filter_flows_by_time(flows, 150, 250)
    assert len(filtered) == 1
    assert filtered[0]["id"] == 2

    # Test exact match start
    filtered = filter_flows_by_time(flows, 100, 100)
    assert len(filtered) == 1
    assert filtered[0]["id"] == 1

    # Test no match
    filtered = filter_flows_by_time(flows, 500, 600)
    assert len(filtered) == 0

    # Test None inputs
    assert len(filter_flows_by_time(flows, None, None)) == 4


def test_review_whois_pins_resolved_public_destination_and_bounds_reply(monkeypatch):
    from app.utils import network_utils as network

    monkeypatch.setattr(network, "_WHOIS_MAX_BYTES", 8, raising=False)
    dns = MagicMock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 43))])
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    sock = MagicMock()
    sock.recv.side_effect = [b"ordinary registration record", b""]
    monkeypatch.setattr(socket, "socket", MagicMock(return_value=sock))
    result = network.get_whois_info("example.com")
    sock.connect.assert_called_once_with(("8.8.8.8", 43))
    assert "size limit" in str(result)


def test_review_whois_requires_all_resolved_candidates_to_be_public(monkeypatch):
    from app.utils import network_utils as network

    candidates = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 43)) for ip in ("8.8.8.8", "192.0.2.7")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_: candidates)
    connect = MagicMock()
    monkeypatch.setattr(socket, "socket", connect)
    assert "must resolve to public addresses" in str(network.get_whois_info("example.com"))
    connect.assert_not_called()


def test_review_whois_read_timeout_uses_remaining_wall_clock(monkeypatch):
    from types import SimpleNamespace

    from app.utils import network_utils as network

    ticks = iter((0, 1, 2, 3, 4, 11))
    monkeypatch.setattr(network, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 43))]
    )
    sock = MagicMock()
    sock.recv.return_value = b"registry notice"
    monkeypatch.setattr(socket, "socket", MagicMock(return_value=sock))
    assert "deadline" in str(network.get_whois_info("example.com"))
    sock.recv.assert_called_once()
    sock.close.assert_called_once()
