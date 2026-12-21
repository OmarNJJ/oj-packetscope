# O J PacketScope

**From network traffic to evidence-driven investigations.**

O J PacketScope is a lightweight Python desktop application for packet analysis and network forensics. It helps analysts inspect captured traffic, follow network events, identify potentially unusual behavior, and navigate directly from findings to the packets that support them.

Built with Python, PySide6, and Scapy, PacketScope supports offline PCAP/PCAPNG analysis and live packet capture. Its Network Storyline correlates DNS and TCP connection events, while its heuristic anomaly detector highlights selected traffic patterns for further investigation.

PacketScope is designed as a focused, approachable network analysis tool. It is not a replacement for Wireshark or a comprehensive intrusion detection system.

## At a glance

- **Inspect traffic:** Browse packets and examine decoded protocol layers.
- **Investigate connections:** Follow related DNS and TCP connection events.
- **Review anomalies:** Examine packet-rate spikes and TCP SYN bursts.
- **Trace findings to evidence:** Navigate from Storyline events and anomaly alerts to associated packets.
- **Work offline or live:** Analyze saved captures or capture authorized traffic from a selected interface.

## Screenshots

### Packet analysis

Inspect packet summaries, endpoints, protocols, and decoded packet details.

![O J PacketScope packet analysis view](screenshots/packets-overview.png)

### Network Storyline

Explore related DNS and TCP connection events, then navigate to the associated packet evidence.

![O J PacketScope Network Storyline view](screenshots/network-storyline.png)

## Features

### Offline packet analysis

- Open PCAP and PCAPNG capture files.
- Browse packets with timestamps, endpoints, protocols, lengths, and summaries.
- Inspect decoded packet layers.
- Apply basic display filters to narrow an investigation.
- View a bounded amount of packet payload data when explicitly requested.

### Live packet capture

- Select an available network interface before starting a capture, such as `eth0` or `lo`.
- Capture traffic through `dumpcap`.
- Process captured packets as they arrive.
- Monitor live capture statistics.
- Investigate captured packets using the application's packet analysis tools.

Live capture requires `dumpcap` to be installed and accessible, along with appropriate operating-system permissions. Interface availability and permission requirements depend on the host operating system and its configuration.

### Network Storyline

Network Storyline connects related network events to help make a capture easier to investigate.

- Display related DNS events.
- Display TCP connection and handshake events.
- Select a Storyline entry to navigate back to its associated packet evidence.

This provides a path from a high-level network event to the underlying packet, rather than requiring investigators to locate it manually.

### Heuristic anomaly detection

PacketScope includes a lightweight traffic anomaly detector that identifies selected patterns during live capture.

- **Packet-rate spikes:** Identify traffic rates that exceed a threshold relative to the observed baseline.
- **TCP SYN bursts:** Identify observation windows containing a high number of TCP SYN packets.

Detection thresholds and the observation window are configurable through the anomaly detector's Python constructor; the current GUI uses its default settings. Alerts include contextual information and references to contributing packets where available. Selecting an alert navigates to its packet evidence in the Packets view.

These findings are heuristic indicators, not proof of malicious activity. Legitimate workloads, scanning, testing, and other network conditions can produce similar patterns.

## Evidence-linked investigation

PacketScope connects findings to the packets behind them.

- Navigate from Network Storyline events to their associated packets.
- Navigate from anomaly alerts to contributing packet evidence.
- Inspect decoded packet layers to understand the underlying traffic.

The goal is to make investigation findings easier to examine and reproduce against the original capture.

## Requirements

- Python 3.10 or newer.
- PySide6.
- Scapy.
- `dumpcap` and appropriate capture permissions for live packet capture.

Offline analysis does not require live-capture privileges. Live capture depends on the availability and configuration of the capture utility and network interfaces.

## Quick start

### 1. Clone the repository

```bash
git clone git@github.com:OmarNJJ/oj-packetscope.git
cd oj-packetscope
```

The SSH URL requires a GitHub account with an appropriate SSH key. If you prefer HTTPS, use:

```bash
git clone https://github.com/OmarNJJ/oj-packetscope.git
cd oj-packetscope
```

### 2. Create a virtual environment

**Linux / Kali Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install PacketScope

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### 4. Launch the application

```bash
packetscope
```

Alternatively:

```bash
python -m packetscope
```

## Live-capture permissions

Live capture requires `dumpcap`, the capture utility provided by Wireshark, and permission to capture on the selected interface.

- **Kali Linux / Debian-based systems:** Install the distribution's supported Wireshark/dumpcap package and follow its documented capture-permission setup.
- **Other Linux distributions:** Follow the distribution's guidance for granting capture access to the appropriate user or group.
- **Windows:** Install a supported Wireshark package and its required capture driver, then follow the installation's permission requirements.
- **macOS:** Install a supported capture utility and configure interface access according to its installation guidance.

Verify that `dumpcap` is available on your system:

```bash
dumpcap --version
```

If the command is not found, install the appropriate capture utility before attempting live capture.

**Security guidance:** Prefer the least-privilege capture configuration supported by your operating system. Avoid running the entire desktop application as root or administrator merely to obtain packet-capture access. You can still use PacketScope for offline analysis without live-capture permissions.

## Usage

### Analyze an existing capture

1. Launch PacketScope.
2. Open a PCAP or PCAPNG file.
3. Browse the packet list and select a packet.
4. Inspect its decoded layers.
5. Use supported filters to narrow the results.
6. Explore Network Storyline and select an event to navigate to its packet evidence.

### Start a live capture

1. Launch PacketScope.
2. Select an available network interface, such as `eth0` or `lo`.
3. Start the capture.
4. Monitor incoming packets and capture statistics.
5. Review anomaly alerts and related packet evidence as needed.

The interfaces shown depend on the host environment. For example, `lo` captures loopback traffic, while `eth0` typically represents an Ethernet interface in a Linux virtual machine.

## Display filters

PacketScope supports a simple filter language for narrowing packet results.

Examples:

```text
tcp
udp and port 53
dns
http
host 192.0.2.10
port 443
tcp and host 192.0.2.10
```

Supported terms:

- `tcp`
- `udp`
- `dns`
- `http`
- `ip`
- `port N`
- `host ADDRESS`

Terms can be joined using `and` or `or`. Parentheses and advanced expressions are not supported. The filter language is a limited subset and is not compatible with the full Wireshark display-filter syntax.

Invalid filters display an error rather than silently matching packets.

## Anomaly detection: interpretation and limitations

PacketScope uses lightweight heuristics rather than a trained machine-learning model or a complete signature-based detection engine.

A packet-rate spike indicates that observed traffic exceeded the detector's configured threshold relative to its baseline. A TCP SYN burst indicates an elevated number of SYN packets within the detector's observation window.

Neither condition independently establishes that an attack is occurring. Interpretation should account for the capture point, normal network behavior, observation window, configured thresholds, and surrounding packet evidence.

PacketScope is intended to support analysis, not replace analyst judgment or dedicated security monitoring systems.

## Privacy and responsible use

- Capture and inspect only traffic you own or are explicitly authorized to analyze.
- Packet captures may contain credentials, personal information, session tokens, and confidential data.
- Store captures securely and sanitize them before sharing.
- Payload preview is opt-in and bounded.
- Treat all captured packet contents as untrusted input. Never execute captured payloads.
- Do not commit sensitive PCAP/PCAPNG files or upload them to public issue trackers.
- Prefer synthetic or sanitized captures in tests, demonstrations, and screenshots.
- Apply least-privilege permissions when configuring live capture.

## Development and testing

Run the test suite from the project root:

```bash
python -m pytest -q
```

The project also includes a GitHub Actions workflow for automated testing.

The current anomaly detector tests cover SYN-burst detection and the relationship between active observation windows and contributing packet evidence.

## Roadmap

Planned improvements include:

- [ ] TCP stream following with privacy controls.
- [ ] User-defined traffic baselines and protocol behavior drift analysis.
- [ ] Exportable investigation reports with reproducible evidence references.
- [ ] Additional anomaly heuristics and configurable detection policies.
- [ ] Expanded protocol analysis and investigation workflows.

The roadmap describes possible future work, not functionality currently available.

## License

O J PacketScope is licensed under the [MIT License](LICENSE).

Copyright (c) 2026 OmarNJJ.

See the `LICENSE` file for the full license text.

---

**O J PacketScope** — turning packet captures into evidence-driven network investigations.
