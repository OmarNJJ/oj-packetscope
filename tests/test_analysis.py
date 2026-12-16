from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from packetscope.analysis import (
    build_network_storyline,
    packet_layers,
    packet_summary,
    payload_preview,
)


def test_packet_summary_has_expected_fields():
    packet = IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=1234, dport=80) / Raw(load=b"GET / HTTP/1.1\r\n")
    result = packet_summary(packet, 0)
    assert result["number"] == 1
    assert result["source"] == "192.0.2.1"
    assert result["destination"] == "198.51.100.2"
    assert result["protocol"] == "HTTP"


def test_payload_preview_is_bounded():
    packet = IP() / TCP() / Raw(load=b"A" * 500)
    preview = payload_preview(packet, 12)
    assert len(preview.splitlines()[0]) == 12
    assert "truncated" in preview


def test_layer_details_do_not_dump_raw_payload():
    packet = IP() / TCP() / Raw(load=b"very-sensitive-test-data")
    result = packet_layers(packet)
    assert "payload omitted" in result
    assert "very-sensitive-test-data" not in result

def test_storyline_detects_dns_query_and_links_packet_number():
    packet = (
        IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.org"))
    )
    packet.time = 1000.0

    events = build_network_storyline([packet])

    assert len(events) == 1
    assert events[0]["type"] == "DNS query"
    assert "example.org" in events[0]["description"]
    assert events[0]["packets"] == [1]


def test_storyline_links_tcp_handshake_packets():
    syn = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=50000, dport=443, flags="S", seq=100
    )
    syn_ack = IP(src="198.51.100.20", dst="192.0.2.10") / TCP(
        sport=443, dport=50000, flags="SA", seq=300, ack=101
    )
    ack = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=50000, dport=443, flags="A", seq=101, ack=301
    )

    syn.time = 1000.0
    syn_ack.time = 1000.1
    ack.time = 1000.2

    events = build_network_storyline([syn, syn_ack, ack])

    handshake_events = [
        event for event in events
        if event["type"] == "TCP handshake observed"
    ]

    assert len(handshake_events) == 1
    assert handshake_events[0]["packets"] == [1, 2, 3]


def test_storyline_does_not_merge_reused_tcp_connections():
    syn1 = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=50000, dport=443, flags="S", seq=100
    )
    syn2 = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=50000, dport=443, flags="S", seq=200
    )
    syn_ack2 = IP(src="198.51.100.20", dst="192.0.2.10") / TCP(
        sport=443, dport=50000, flags="SA", seq=300, ack=201
    )
    ack2 = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=50000, dport=443, flags="A", seq=201, ack=301
    )

    for index, packet in enumerate((syn1, syn2, syn_ack2, ack2)):
        packet.time = 1000.0 + index * 0.1

    events = build_network_storyline([syn1, syn2, syn_ack2, ack2])

    handshakes = [
        event for event in events
        if event["type"] == "TCP handshake observed"
    ]

    assert len(handshakes) == 1
    assert handshakes[0]["packets"] == [2, 3, 4]
