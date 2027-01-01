"""Lightweight, explainable indicators for unusual packet traffic."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from time import monotonic

from scapy.layers.inet import TCP
from scapy.packet import Packet


@dataclass(frozen=True)
class AnomalyAlert:
    """A detected traffic pattern, not a definitive attack diagnosis."""

    kind: str
    severity: str
    message: str
    observed: float
    threshold: float
    evidence_packets: tuple[int, ...] = ()


class TrafficAnomalyDetector:
    """Detect packet-rate spikes and bursts of TCP SYN packets."""

    def __init__(
        self,
        *,
        window_seconds: float = 10.0,
        spike_multiplier: float = 3.0,
        min_baseline_pps: float = 5.0,
        syn_threshold: int = 30,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if spike_multiplier <= 1:
            raise ValueError("spike_multiplier must be greater than 1")
        if min_baseline_pps <= 0 or syn_threshold <= 0:
            raise ValueError("thresholds must be positive")

        self.window_seconds = window_seconds
        self.spike_multiplier = spike_multiplier
        self.min_baseline_pps = min_baseline_pps
        self.syn_threshold = syn_threshold

        self._samples: deque[tuple[float, int | None, int]] = deque()
        self._baseline_pps: float | None = None
        self._first_packet_at: float | None = None
        self._last_alert: dict[str, float] = {}
        self._syn_count = 0

    def reset(self) -> None:
        """Clear history when a new capture starts."""
        self._samples.clear()
        self._baseline_pps = None
        self._first_packet_at = None
        self._last_alert.clear()
        self._syn_count = 0

    def update(
        self,
        packet: Packet,
        *,
        now: float | None = None,
        packet_number: int | None = None,
    ) -> list[AnomalyAlert]:
        """Record a packet and return any newly detected indicators.

        `now` can be supplied by tests to make results deterministic.
        """
        if now is not None:
            timestamp = now
        else:
            packet_time = getattr(packet, "time", None)
            timestamp = (
                float(packet_time)
                if packet_time is not None
                else monotonic()
            )
        if self._first_packet_at is None:
            self._first_packet_at = timestamp
        is_syn = 0

        if packet.haslayer(TCP):
            flags = int(packet[TCP].flags)
            # SYN set, ACK clear: initial TCP connection attempt.
            is_syn = int(bool(flags & 0x02) and not bool(flags & 0x10))

        self._samples.append((timestamp, packet_number, is_syn))
        self._syn_count += is_syn
        cutoff = timestamp - self.window_seconds

        while self._samples and self._samples[0][0] < cutoff:
            self._syn_count -= self._samples.popleft()[2]

        # Keep this constant-time: it runs for every captured packet.
        count = len(self._samples)
        syn_count = self._syn_count
        current_pps = count / self.window_seconds
        alerts: list[AnomalyAlert] = []

        if (
            self._baseline_pps is not None
            and self._baseline_pps >= self.min_baseline_pps
            and current_pps >= self._baseline_pps * self.spike_multiplier
            and self._can_alert("traffic_spike", timestamp)
        ):
            alerts.append(
                AnomalyAlert(
                    kind="traffic_spike",
                    severity="warning",
                    message="Packet rate is elevated above the recent baseline.",
                    observed=round(current_pps, 2),
                    threshold=round(
                        self._baseline_pps * self.spike_multiplier, 2
                    ),
                    evidence_packets=tuple(
                        number for _, number, _ in self._samples
                        if number is not None
                    ),
                )
            )

        if (
            syn_count >= self.syn_threshold
            and self._can_alert("tcp_syn_burst", timestamp)
        ):
            alerts.append(
                AnomalyAlert(
                    kind="tcp_syn_burst",
                    severity="warning",
                    message="High volume of initial TCP SYN packets in the window.",
                    observed=float(syn_count),
                    threshold=float(self.syn_threshold),
                    evidence_packets=tuple(
                        number for _, number, syn in self._samples
                        if number is not None and syn
                    ),
                )
            )

        # Smooth the baseline; the first full window establishes it.
        if self._baseline_pps is None:
            if timestamp - self._first_packet_at >= self.window_seconds:
                self._baseline_pps = current_pps
        elif current_pps < self._baseline_pps:
            # Let the baseline fall with quieter traffic, but never rise
            # in response to increasing traffic and absorb a developing spike.
            self._baseline_pps = (
                0.9 * self._baseline_pps + 0.1 * current_pps
            )

        return alerts

    def _can_alert(self, kind: str, timestamp: float) -> bool:
        """Limit repeated alerts of the same kind to once per window."""
        previous = self._last_alert.get(kind)
        if previous is not None and timestamp - previous < self.window_seconds:
            return False
        self._last_alert[kind] = timestamp
        return True
