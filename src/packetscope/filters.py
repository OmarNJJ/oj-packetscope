
"""Display-filter language for PacketScope."""
from __future__ import annotations

import ipaddress
import re

from scapy.layers.dns import DNS
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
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
    http = packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse)
    http = http or lower.startswith((
        b"get ", b"post ", b"put ", b"head ", b"delete ",
        b"options ", b"patch ", b"http/1.",
    ))

    return {
        "ip": bool(packet.haslayer(IP) or packet.haslayer(IPv6)),
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "tcp": packet.haslayer(TCP),
        "udp": packet.haslayer(UDP),
        "dns": packet.haslayer(DNS),
        "http": http,
    }


def _term_matches(term: str, packet: Packet) -> bool:
    meta = _metadata(packet)
    token = term.strip().lower()

    if token in {"tcp", "udp", "dns", "http", "ip"}:
        return bool(meta[token])

    match = re.fullmatch(r"port\s+(\d+)", token)
    if match:
        port = int(match.group(1))
        if not 0 <= port <= 65535:
            raise FilterError("Port must be between 0 and 65535.")
        return port in (meta["sport"], meta["dport"])


    match = re.fullmatch(r"(host|src|dst|net)\s+([^\s()]+)", token)
    if match:
        kind, value = match.groups()

        if kind == "net":
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise FilterError(f"Invalid IP network: {value}") from exc

            for endpoint in (meta["src"], meta["dst"]):
                if not endpoint:
                    continue
                try:
                    if ipaddress.ip_address(endpoint) in network:
                        return True
                except ValueError:
                    continue
            return False

        try:
            address = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise FilterError(f"Invalid IP address: {value}") from exc

        if kind == "src":
            return address == meta["src"]
        if kind == "dst":
            return address == meta["dst"]

        return address == meta["src"] or address == meta["dst"]


    raise FilterError(f"Unsupported filter term: {term}")


_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_KEYWORDS = {"and", "or"}


def _tokenize(expression: str) -> list[str]:
    tokens = _TOKEN_RE.findall(expression)
    if "".join(tokens).replace("and", "").replace("or", "") == "" and tokens:
        raise FilterError("Invalid filter expression.")

    # Ensure tokenization did not silently skip unsupported characters.
    if "".join(tokens) != re.sub(r"\s+", "", expression):
        raise FilterError("Invalid characters in filter expression.")

    return tokens


class _Parser:
    def __init__(self, tokens: list[str], packet: Packet):
        self.tokens = tokens
        self.packet = packet
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise FilterError("Unexpected end of filter expression.")
        self.pos += 1
        return token

    def parse(self) -> bool:
        result = self._parse_or()
        if self._peek() is not None:
            raise FilterError(f"Unexpected token: {self._peek()}")
        return result

    def _parse_or(self) -> bool:
        result = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._take()
            right = self._parse_and()
            result = result or right
        return result

    def _parse_and(self) -> bool:
        result = self._parse_primary()
        while (self._peek() or "").lower() == "and":
            self._take()
            right = self._parse_primary()
            result = result and right
        return result

    def _parse_primary(self) -> bool:
        token = self._peek()
        if token is None:
            raise FilterError("Expected a filter term.")

        if token == "(":
            self._take()
            result = self._parse_or()
            if self._peek() != ")":
                raise FilterError("Missing closing parenthesis.")
            self._take()
            return result

        if token == ")":
            raise FilterError("Unexpected closing parenthesis.")

        if token.lower() in _KEYWORDS:
            raise FilterError(f"Expected a filter term, got '{token}'.")

        # Terms such as 'port 443' and 'host 192.0.2.1' use two tokens.
        self._take()
        if token.lower() in {"port", "host", "src", "dst", "net"}:
            value = self._peek()
            if value is None or value.lower() in _KEYWORDS or value in {"(", ")"}:
                raise FilterError(f"Expected a value after '{token}'.")
            self._take()
            token = f"{token} {value}"

        return _term_matches(token, self.packet)


def matches_filter(packet: Packet, expression: str) -> bool:
    """Evaluate filters with parentheses and AND-before-OR precedence.

    Supported terms: tcp, udp, dns, http, ip, port N, host IP,
    src IP, dst IP, and net CIDR.
    """
    if not expression.strip():
        return True

    tokens = _tokenize(expression)
    if not tokens:
        return True

    return _Parser(tokens, packet).parse()

