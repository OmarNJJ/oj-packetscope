"""Small, deliberately limited display-filter language for PacketScope."""
from __future__ import annotations

import ipaddress
import re
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw


class FilterError(ValueError):
    """Raised when a display filter is invalid or unsupported."""


def _metadata(packet: Packet) -> dict:
    src = dst = ""
    if packet.haslayer(IP):
        src, dst = packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        src, dst = packet[IPv6].src, packet[IPv6].dst

    sport = dport = None
    if packet.haslayer(TCP):
        sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)

    payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
    lower = payload.lstrip().lower()
    http = lower.startswith((b"get ", b"post ", b"put ", b"head ", b"delete ", b"options ", b"patch ", b"http/1."))
    return {
        "ip": bool(packet.haslayer(IP) or packet.haslayer(IPv6)),
        "src": src, "dst": dst, "sport": sport, "dport": dport,
        "tcp": packet.haslayer(TCP), "udp": packet.haslayer(UDP),
        "dns": packet.haslayer(DNS), "http": http,
    }


def _term_matches(term: str, packet: Packet) -> bool:
    meta = _metadata(packet)
    token = term.strip().lower()
    if token in {"tcp", "udp", "dns", "http", "ip"}:
        return bool(meta[token])
    match = re.fullmatch(r"port\s+(\d{1,5})", token)
    if match:
        port = int(match.group(1))
        if not 0 <= port <= 65535:
            raise FilterError("Port must be between 0 and 65535.")
        return port in (meta["sport"], meta["dport"])
    match = re.fullmatch(r"host\s+([^\s]+)", token)
    if match:
        address = match.group(1)
        try:
            ipaddress.ip_address(address)
        except ValueError as exc:
            raise FilterError(f"Invalid IP address: {address}") from exc
        return address == meta["src"] or address == meta["dst"]
    raise FilterError(f"Unsupported filter term: {term}")


def matches_filter(packet: Packet, expression: str) -> bool:
    """Evaluate simple terms joined by 'and' or 'or', left to right.

    Parentheses and more advanced syntax are intentionally unsupported.
    """
    expression = expression.strip()
    if not expression:
        return True
    parts = re.split(r"\s+(and|or)\s+", expression, flags=re.IGNORECASE)
    if not parts or len(parts) % 2 == 0:
        raise FilterError("Invalid filter. Join supported terms with 'and' or 'or'.")
    result = _term_matches(parts[0], packet)
    for index in range(1, len(parts), 2):
        operator, term = parts[index].lower(), parts[index + 1]
        value = _term_matches(term, packet)
        result = (result and value) if operator == "and" else (result or value)
    return result
