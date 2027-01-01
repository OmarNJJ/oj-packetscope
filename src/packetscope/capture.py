"""Offline capture loading helpers."""
from pathlib import Path
from scapy.utils import PcapReader


def load_capture(path: str | Path, max_packets: int = 100_000, should_stop=None):
    """Load packets from a capture, with a guard against unexpectedly huge files."""
    if max_packets < 1:
        raise ValueError("max_packets must be at least 1")
    packets = []
    with PcapReader(str(path)) as reader:
        for packet in reader:
            if should_stop is not None and should_stop():
                break
            packets.append(packet)
            if len(packets) >= max_packets:
                break
    return packets
