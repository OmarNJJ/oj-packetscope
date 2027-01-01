"""Packet metadata extraction without executing or retaining payloads."""
from __future__ import annotations

from datetime import datetime, timezone

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import _ICMPv6 as ICMPv6, IPv6
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw


def packet_summary(packet: Packet, index: int) -> dict:
    """Return a concise summary of a captured packet."""
    timestamp = float(getattr(packet, "time", 0.0))

    try:
        time_text = datetime.fromtimestamp(
            timestamp, tz=timezone.utc
        ).strftime("%H:%M:%S.%f")[:-3]
    except (ValueError, OverflowError, OSError):
        time_text = "Unknown"

    source = "Unknown"
    destination = "Unknown"
    protocol = "Other"
    length = len(bytes(packet))

    if packet.haslayer(IP):
        source = packet[IP].src
        destination = packet[IP].dst
    elif packet.haslayer(IPv6):
        source = packet[IPv6].src
        destination = packet[IPv6].dst
    elif packet.haslayer(Ether):
        source = packet[Ether].src
        destination = packet[Ether].dst

    if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
        protocol = "HTTP"
    elif packet.haslayer(DNS):
        protocol = "DNS"
    elif packet.haslayer(TCP):
        protocol = "TCP"
    elif packet.haslayer(UDP):
        protocol = "UDP"
    elif packet.haslayer(ICMPv6):
        protocol = "ICMPv6"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    elif packet.haslayer(ARP):
        protocol = "ARP"
    elif packet.haslayer(IPv6):
        protocol = "IPv6"
    elif packet.haslayer(IP):
        protocol = "IP"
    elif packet.haslayer(Ether):
        protocol = "Ethernet"

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        if tcp.dport == 443 or tcp.sport == 443:
            protocol = "TLS/TCP"
        elif tcp.dport == 80 or tcp.sport == 80:
            protocol = "HTTP"

    summary = ""
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        try:
            query_name = packet[DNSQR].qname
            if isinstance(query_name, bytes):
                query_name = query_name.decode(
                    "utf-8", errors="replace"
                )
            summary = f"DNS: {str(query_name).rstrip('.')}"
        except Exception:
            summary = "DNS packet"
    elif packet.haslayer(TCP):
        tcp = packet[TCP]
        summary = f"TCP {tcp.sport} → {tcp.dport}"
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        summary = f"UDP {udp.sport} → {udp.dport}"

    return {
        "number": index + 1,
        "time": time_text,
        "timestamp": timestamp,
        "source": source,
        "destination": destination,
        "protocol": protocol,
        "length": length,
        "info": summary,
    }


def _format_layer_field(layer_name: str, field_name: str, value) -> str:
    """Add human-readable meanings to selected protocol field values."""
    if layer_name == "Ether" and field_name == "type":
        if value == 0x0800:
            return "IPv4 (0x0800)"
        if value == 0x86DD:
            return "IPv6 (0x86DD)"
        if value == 0x0806:
            return "ARP (0x0806)"

    if layer_name == "IP" and field_name == "proto":
        protocols = {
            1: "ICMP (1)",
            6: "TCP (6)",
            17: "UDP (17)",
            41: "IPv6 encapsulation (41)",
            47: "GRE (47)",
            50: "ESP (50)",
            58: "ICMPv6 (58)",
        }
        return protocols.get(value, str(value))

    if layer_name == "TCP" and field_name == "flags":
        flag_names = {
            "F": "FIN — connection closing",
            "S": "SYN — connection initiation",
            "R": "RST — connection reset",
            "P": "PSH — push data",
            "A": "ACK — acknowledgment",
            "U": "URG — urgent data",
            "E": "ECE — congestion notification",
            "C": "CWR — congestion window reduced",
        }
        flags = str(value)
        if not flags:
            return "None"
        return " + ".join(
            f"{flag} ({flag_names.get(flag, 'Unknown')})"
            for flag in flags
        )

    return str(value)

def packet_layers(packet: Packet) -> str:
    """Describe packet layers without exposing raw payload contents."""
    lines = []
    current = packet

    while isinstance(current, Packet):
        layer_name = current.__class__.__name__

        if isinstance(current, Raw):
            lines.append("Raw: payload omitted from layer details")
        else:
            lines.append(f"Layer: {layer_name}")

            # Show decoded fields only, never serialize or dump the layer.
            try:
                for field in current.fields_desc:
                    field_name = field.name

                    if field_name not in current.fields:
                        continue

                    value = current.fields[field_name]

                    # Avoid displaying nested packet data or byte payloads.
                    if isinstance(value, (bytes, bytearray, Packet)):
                        continue

                    formatted_value = _format_layer_field(
                        layer_name, field_name, value
                    )
                    lines.append(f"  {field_name}: {formatted_value}")
            except Exception:
                lines.append("  (Unable to display layer fields)")

        if not isinstance(current.payload, Packet):
            break

        if current.payload.__class__.__name__ == "NoPayload":
            break

        current = current.payload

    return "\n".join(lines)



def payload_preview(packet: Packet, limit: int = 256) -> str:
    """Return a bounded, printable preview of raw payload bytes."""
    if limit < 0:
        raise ValueError("limit must not be negative")

    # Scapy decodes HTTP into its own layers, so there may be no Raw layer.
    http = packet.getlayer(HTTPRequest) or packet.getlayer(HTTPResponse)
    if limit == 0 or (http is None and not packet.haslayer(Raw)):
        return "(No raw payload available.)"

    payload = bytes(http) if http is not None else bytes(packet[Raw].load)
    preview = payload[:limit]

    text = "".join(
        chr(byte) if 32 <= byte <= 126 else "."
        for byte in preview
    )

    if len(payload) > limit:
        text += f"\n[truncated: showing {limit} of {len(payload)} bytes]"

    return text


def build_network_storyline(packets: list[Packet]) -> list[dict]:
    """Build a chronological timeline with evidence packet numbers."""
    events = []
    connections = {}

    for index, packet in enumerate(packets):
        packet_number = index + 1
        timestamp = float(getattr(packet, "time", 0.0))

        src = ""
        dst = ""

        if packet.haslayer(IP):
            src = packet[IP].src
            dst = packet[IP].dst
        elif packet.haslayer(IPv6):
            src = packet[IPv6].src
            dst = packet[IPv6].dst

        # DNS activity
        if packet.haslayer(DNS):
            dns = packet[DNS]

            if dns.qr == 0 and packet.haslayer(DNSQR):
                try:
                    raw_name = packet[DNSQR].qname

                    if isinstance(raw_name, bytes):
                        name = raw_name.rstrip(b"\x00").decode(
                            "utf-8", errors="replace"
                        )
                    else:
                        name = str(raw_name)

                    name = name.rstrip(".")
                    if not name:
                        name = "(empty name)"

                except Exception:
                    name = "(unreadable name)"

                events.append({
                    "time": timestamp,
                    "type": "DNS query",
                    "description": f"DNS query for {name}",
                    "packets": [packet_number],
                    "source": src,
                    "destination": dst,
                })

            elif dns.qr == 1:
                events.append({
                    "time": timestamp,
                    "type": "DNS response",
                    "description": (
                        f"DNS response (answers: {int(dns.ancount)})"
                    ),
                    "packets": [packet_number],
                    "source": src,
                    "destination": dst,
                })

        # TCP activity
        if not packet.haslayer(TCP) or not src or not dst:
            continue

        tcp = packet[TCP]
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flags = int(tcp.flags)

        endpoint_a = (src, sport)
        endpoint_b = (dst, dport)
        connection_key = tuple(sorted((endpoint_a, endpoint_b)))

        connection = connections.setdefault(
            connection_key,
            {
                "syn": None,
                "syn_seq": None,
                "syn_ack": None,
                "ack": None,
                "handshake_reported": False,
            },
        )

        # Initial SYN: a new sequence number starts a fresh attempt.
        if flags & 0x02 and not flags & 0x10:
            seq = int(tcp.seq)
            if connection["syn"] is None or connection["syn_seq"] != seq:
                connection.update({
                    "syn": packet_number,
                    "syn_seq": seq,
                    "syn_ack": None,
                    "ack": None,
                    "handshake_reported": False,
                    "syn_ack_seq": None,
                })

                events.append({
                    "time": timestamp,
                    "type": "TCP connection attempt",
                    "description": f"SYN {src}:{sport} → {dst}:{dport}",
                    "packets": [packet_number],
                    "source": src,
                    "destination": dst,
                })

        # SYN-ACK must acknowledge the currently tracked SYN.
        elif flags & 0x12 == 0x12:
            expected_ack = (
                (connection["syn_seq"] + 1) & 0xFFFFFFFF
                if connection["syn_seq"] is not None
                else None
            )
            if (
                connection["syn"] is not None
                and int(tcp.ack) == expected_ack
                and connection["syn_ack"] is None
            ):
                connection["syn_ack"] = packet_number
                connection["syn_ack_seq"] = int(tcp.seq)

                events.append({
                    "time": timestamp,
                    "type": "TCP handshake response",
                    "description": f"SYN-ACK {src}:{sport} → {dst}:{dport}",
                    "packets": [packet_number],
                    "source": src,
                    "destination": dst,
                })

        # Final ACK must acknowledge the tracked SYN-ACK sequence.
        elif flags & 0x10 and not flags & 0x02:
            if (
                connection["syn"] is not None
                and connection["syn_ack"] is not None
                and packet_number > connection["syn_ack"]
                and not connection["handshake_reported"]
                and int(tcp.ack)
                == ((connection["syn_ack_seq"] + 1) & 0xFFFFFFFF)
            ):
                connection["ack"] = packet_number
                connection["handshake_reported"] = True

                events.append({
                    "time": timestamp,
                    "type": "TCP handshake observed",
                    "description": (
                        "TCP handshake observed in packets "
                        f"{connection['syn']}, "
                        f"{connection['syn_ack']}, "
                        f"{connection['ack']}"
                    ),
                    "packets": [
                        connection["syn"],
                        connection["syn_ack"],
                        connection["ack"],
                    ],
                    "source": src,
                    "destination": dst,
                })

    events.sort(key=lambda event: event["time"])
    return events
