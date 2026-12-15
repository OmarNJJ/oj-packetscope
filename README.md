# O J PacketScope

**Desktop packet analysis and network forensics for authorized traffic.**

PacketScope is a Python desktop application for inspecting PCAP/PCAPNG captures, reviewing packet metadata, filtering common protocols, and examining decoded layers. This first milestone focuses on offline analysis; live capture and advanced behavior analytics are planned.

> **Responsible use:** Inspect only traffic you own or are explicitly authorized to analyze. Captures may contain credentials, personal data, and confidential information. Store them securely and redact them before sharing. PacketScope never executes captured payloads.

## MVP scope

- Open PCAP and PCAPNG files using Scapy.
- Packet table with timestamps, endpoints, protocol, length, and summary.
- Simple display filters for TCP, UDP, DNS, HTTP, IP, port, and host.
- Selected-packet decoded layer details.
- Bounded, opt-in payload preview.
- Unit tests and GitHub Actions CI.

This is an early version, not a replacement for Wireshark or a full protocol dissector. HTTPS application content is encrypted and is not decoded as HTTP. The filter language is a documented subset and does not implement Wireshark display-filter syntax.

## Requirements

Python 3.10+, PySide6, and Scapy.

## Install

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Run

```bash
packetscope
# or
python -m packetscope
```

Choose **Open PCAP** to load a `.pcap` or `.pcapng` file. Select a packet to inspect decoded layers. Payload preview is disabled until explicitly requested and is limited to a small number of bytes.

## Filter examples

```text
tcp
udp and port 53
dns
http
host 192.0.2.10
port 443
tcp and host 192.0.2.10
```

Supported terms are `tcp`, `udp`, `dns`, `http`, `ip`, `port N`, and `host ADDRESS`, joined with `and` or `or`. Parentheses and advanced expressions are not supported. Invalid filters display an error instead of silently matching packets.

## Roadmap

- [x] Initial offline capture viewer and protocol summaries
- [x] Basic filter language and packet details
- [x] Unit tests and CI workflow
- [ ] TCP stream following with privacy controls
- [ ] Live capture with interface selection and OS permission guidance
- [ ] **Network Behavior Storyline** — link related DNS and connection events to packet evidence
- [ ] **Protocol Behavior Drift** — compare traffic with a user-defined baseline
- [ ] **Evidence-linked findings** — packet references, confidence, and reproducible report exports

Roadmap items are planned, not current capabilities. Claims of uniqueness require separate market and prior-art research.

## Privacy and security

- Treat packet contents as untrusted input; never execute data from captures.
- Payload preview is opt-in and capped.
- Do not commit sensitive PCAP files or upload them to public issue trackers.
- Prefer synthetic or sanitized captures in tests and screenshots.

## License

No license has been selected yet. Until one is added, all rights are reserved; ask the repository owner before redistributing this project.
