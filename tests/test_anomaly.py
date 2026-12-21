import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from packetscope.anomaly import TrafficAnomalyDetector


def test_detects_high_tcp_syn_activity():
    detector = TrafficAnomalyDetector(
        window_seconds=10,
        syn_threshold=3,
    )

    alerts = []
    for i in range(3):
        packet = Ether() / IP() / TCP(flags="S", dport=80)
        alerts.extend(detector.update(packet, now=float(i)))

    assert any(alert.kind == "tcp_syn_burst" for alert in alerts)


def test_ack_packets_do_not_count_as_initial_syn():
    detector = TrafficAnomalyDetector(
        window_seconds=10,
        syn_threshold=2,
    )

    alerts = []
    for i in range(3):
        packet = Ether() / IP() / TCP(flags="SA", sport=80)
        alerts.extend(detector.update(packet, now=float(i)))

    assert not any(alert.kind == "tcp_syn_burst" for alert in alerts)


def test_normal_udp_traffic_does_not_trigger_syn_alert():
    detector = TrafficAnomalyDetector(syn_threshold=2)

    alerts = []
    for i in range(5):
        packet = Ether() / IP() / UDP()
        alerts.extend(detector.update(packet, now=float(i)))

    assert not any(alert.kind == "tcp_syn_burst" for alert in alerts)


def test_reset_clears_capture_history():
    detector = TrafficAnomalyDetector(syn_threshold=2)

    detector.update(Ether() / IP() / TCP(flags="S"), now=0)
    detector.reset()
    alerts = detector.update(
        Ether() / IP() / TCP(flags="S"),
        now=1,
    )

    assert not any(alert.kind == "tcp_syn_burst" for alert in alerts)


def test_rejects_invalid_thresholds():
    with pytest.raises(ValueError):
        TrafficAnomalyDetector(window_seconds=0)

    with pytest.raises(ValueError):
        TrafficAnomalyDetector(spike_multiplier=1)

    with pytest.raises(ValueError):
        TrafficAnomalyDetector(syn_threshold=0)


def test_traffic_spike_requires_an_established_baseline():
    detector = TrafficAnomalyDetector(
        window_seconds=2,
        min_baseline_pps=1,
        spike_multiplier=2,
        syn_threshold=100,
    )

    # A single packet must not immediately establish a baseline
    # and report a spike.
    alerts = detector.update(Ether() / IP() / UDP(), now=0)
    assert not any(alert.kind == "traffic_spike" for alert in alerts)


def test_detector_expires_old_packets_from_window():
    detector = TrafficAnomalyDetector(
        window_seconds=2,
        syn_threshold=2,
    )

    detector.update(Ether() / IP() / TCP(flags="S"), now=0)
    alerts = detector.update(
        Ether() / IP() / TCP(flags="S"),
        now=5,
    )

    assert not any(alert.kind == "tcp_syn_burst" for alert in alerts)


def test_syn_burst_alert_links_contributing_packet_numbers():
    detector = TrafficAnomalyDetector(
        window_seconds=10,
        syn_threshold=3,
    )

    alerts = []
    for number in range(1, 5):
        packet = Ether() / IP() / TCP(flags="S", dport=80)
        alerts.extend(
            detector.update(packet, now=float(number), packet_number=number)
        )

    syn_alerts = [
        alert for alert in alerts
        if alert.kind == "tcp_syn_burst"
    ]

    assert syn_alerts
    assert syn_alerts[0].evidence_packets == (1, 2, 3)


def test_expired_packets_are_excluded_from_alert_evidence():
    detector = TrafficAnomalyDetector(
        window_seconds=2,
        syn_threshold=1,
    )

    first_alerts = detector.update(
        Ether() / IP() / TCP(flags="S"),
        now=0,
        packet_number=1,
    )
    second_alerts = detector.update(
        Ether() / IP() / TCP(flags="S"),
        now=5,
        packet_number=2,
    )

    first_syn_alert = next(
        alert for alert in first_alerts
        if alert.kind == "tcp_syn_burst"
    )
    second_syn_alert = next(
        alert for alert in second_alerts
        if alert.kind == "tcp_syn_burst"
    )

    assert first_syn_alert.evidence_packets == (1,)
    assert second_syn_alert.evidence_packets == (2,)


def test_traffic_spike_alert_links_contributing_packet_numbers():
    detector = TrafficAnomalyDetector(
        window_seconds=2,
        min_baseline_pps=1,
        spike_multiplier=2,
        syn_threshold=100,
    )

    # Establish a baseline of 1 packet per second.
    detector.update(
        Ether() / IP() / UDP(),
        now=0,
        packet_number=1,
    )
    detector.update(
        Ether() / IP() / UDP(),
        now=2,
        packet_number=2,
    )

    # Increase traffic enough to exceed the baseline threshold.
    alerts = []
    for number, timestamp in enumerate((2.1, 2.2, 2.3, 2.4), start=3):
        alerts.extend(
            detector.update(
                Ether() / IP() / UDP(),
                now=timestamp,
                packet_number=number,
            )
        )

    spike_alerts = [
        alert for alert in alerts
        if alert.kind == "traffic_spike"
    ]

    assert spike_alerts
    assert spike_alerts[0].evidence_packets
    assert spike_alerts[0].evidence_packets == (2, 3, 4, 5)
