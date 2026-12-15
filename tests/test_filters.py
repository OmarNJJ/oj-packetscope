from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
import pytest

from packetscope.filters import FilterError, matches_filter


def test_tcp_and_port_filter():
    packet = IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=12345, dport=443)
    assert matches_filter(packet, "tcp")
    assert matches_filter(packet, "tcp and port 443")
    assert not matches_filter(packet, "udp")


def test_host_filter():
    packet = IP(src="192.0.2.1", dst="198.51.100.2") / UDP(sport=53, dport=53000)
    assert matches_filter(packet, "host 192.0.2.1")
    assert not matches_filter(packet, "host 203.0.113.9")


def test_dns_filter():
    packet = IP() / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org"))
    assert matches_filter(packet, "dns")
    assert matches_filter(packet, "dns or tcp")
    assert not matches_filter(packet, "dns and tcp")


def test_http_filter_detects_common_cleartext_request():
    packet = IP() / TCP(sport=50000, dport=80) / Raw(load=b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
    assert matches_filter(packet, "http")


def test_invalid_filter_is_rejected():
    packet = IP() / TCP()
    with pytest.raises(FilterError):
        matches_filter(packet, "frame contains secret")

def test_and_has_precedence_over_or():
    packet = IP(src="192.0.2.1", dst="198.51.100.2") / TCP(dport=80)

    # tcp OR (udp AND port 53) should match this TCP packet.
    assert matches_filter(packet, "tcp or udp and port 53")

    # (tcp OR udp) AND port 53 should not match this TCP packet.
    assert not matches_filter(packet, "(tcp or udp) and port 53")


def test_parentheses_override_precedence():
    packet = IP() / UDP(sport=53000, dport=53)

    assert matches_filter(packet, "(tcp or udp) and port 53")
    assert not matches_filter(packet, "(tcp and port 443) or (udp and port 443)")


def test_nested_parentheses():
    packet = IP() / TCP(dport=443)

    assert matches_filter(packet, "((tcp)) and (port 443 or port 80)")


@pytest.mark.parametrize(
    "expression",
    [
        "tcp and",
        "or tcp",
        "(tcp or udp",
        "tcp or udp)",
        "tcp and or udp",
        "()",
        "port",
        "host",
    ],
)
def test_malformed_filter_is_rejected(expression):
    packet = IP() / TCP(dport=443)

    with pytest.raises(FilterError):
        matches_filter(packet, expression)
