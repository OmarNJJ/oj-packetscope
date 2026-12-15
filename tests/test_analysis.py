from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from packetscope.analysis import packet_layers, packet_summary, payload_preview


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
