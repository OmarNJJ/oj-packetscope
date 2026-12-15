"""Packet metadata extraction without executing or retaining payloads."""
from __future__ import annotations

from datetime import datetime, timezone
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw


def packet_summary(packet: Packet, index: int) -> dict:
    timestamp = float(getattr(packet, "time", 0.0))
    try:
        time_text = datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone().strftime("%H:%M:%S.%f")[:-3]
    except (OverflowError, OSError, ValueError):
        time_text = "unknown"

    src = dst = "-"
    if packet.haslayer(IP):
        src, dst = packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        src, dst = packet[IPv6].src, packet[IPv6].dst
    elif packet.haslayer(Ether):
        src, dst = packet[Ether].src, packet[Ether].dst

    protocol = "OTHER"
    info = packet.__class__.__name__
    if packet.haslayer(DNS):
        protocol = "DNS"
        dns = packet[DNS]
        if dns.qr == 0 and packet.haslayer(DNSQR):
            try:
                name = packet[DNSQR].qname.decode("idna", errors="replace").rstrip(".")
            except Exception:
                name = "(unreadable name)"
            info = f"Query: {name}"
        else:
            info = f"DNS response (answers: {int(dns.ancount)})"
    elif packet.haslayer(TCP):
        protocol = "TCP"
        tcp = packet[TCP]
        info = f"{int(tcp.sport)} → {int(tcp.dport)} [flags {tcp.flags}]"
        if packet.haslayer(Raw):
            data = bytes(packet[Raw].load).lstrip().lower()
            if data.startswith((b"get ", b"post ", b"put ", b"head ", b"delete ", b"http/1.")):
                protocol = "HTTP"
                info = "Cleartext HTTP data"
    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp = packet[UDP]
        info = f"{int(udp.sport)} → {int(udp.dport)}"
    elif packet.haslayer(IP) or packet.haslayer(IPv6):
        protocol = "IP"

    return {
        "number": index + 1,
        "time": time_text,
        "source": src,
        "destination": dst,
        "protocol": protocol,
        "length": len(packet),
        "info": info,
    }


def packet_layers(packet: Packet) -> str:
    """Return decoded layer fields while avoiding automatic raw-payload dumps."""
    lines: list[str] = []
    current = packet
    depth = 0
    while current is not None and depth < 32:
        lines.append(f"[{current.__class__.__name__}]")
        try:
            fields = current.fields
            for name, value in fields.items():
                if name in {"load"}:
                    lines.append(f"  {name}: <payload omitted; use the bounded preview>")
                else:
                    rendered = repr(value)
                    if len(rendered) > 240:
                        rendered = rendered[:237] + "..."
                    lines.append(f"  {name}: {rendered}")
        except Exception:
            lines.append("  (fields unavailable)")
        current = current.payload
        if current.__class__.__name__ == "NoPayload":
            break
        depth += 1
    return "\n".join(lines)


def payload_preview(packet: Packet, limit: int = 256) -> str:
    """Explicitly bounded payload preview. Call only after user opt-in."""
    limit = max(0, min(int(limit), 1024))
    if not packet.haslayer(Raw) or limit == 0:
        return "(No raw payload available.)"
    data = bytes(packet[Raw].load)[:limit]
    text = data.decode("utf-8", errors="replace")
    return text + ("\n… (truncated)" if len(bytes(packet[Raw].load)) > limit else "")
