
"""PySide6 desktop interface for offline packet inspection."""
from __future__ import annotations

import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from scapy.packet import Packet

from .analysis import (
    build_network_storyline,
    packet_layers,
    packet_summary,
    payload_preview,
)
from .anomaly import TrafficAnomalyDetector
from .capture import load_capture
from .live_capture import (
    LiveCaptureWorker,
    available_interfaces,
    check_capture_access,
)
from .filters import FilterError, matches_filter


class PacketScopeWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("O J PacketScope")
        icon_path = Path(__file__).parent / "assets" / "packetscope.svg"
        self.setWindowIcon(QIcon(str(icon_path)))
        self.resize(1180, 760)

        self.packets: list[Packet] = []
        self.visible_indices: list[int] = []
        self.storyline_events: list[dict] = []
        self.live_worker: LiveCaptureWorker | None = None
        self.live_mode = False
        self._history_limit_reached = False
        self._live_capture_error: str | None = None
        self.live_packets_seen = 0
        self.max_live_packets = 100_000
        self._stats_interval_packets = 0
        self._stats_interval_bytes = 0
        self._stats_interval_started = time.monotonic()
        self._protocol_counts = Counter()
        self.anomaly_detector = TrafficAnomalyDetector()
        self.anomaly_alerts: list[dict] = []

        self.live_timer = QTimer(self)
        self.live_timer.setInterval(100)
        self.live_timer.timeout.connect(self.drain_live_packets)

        self.stats_timer = QTimer(self)
        self.stats_timer.setInterval(1000)
        self.stats_timer.timeout.connect(self.update_live_stats)

        root = QWidget()
        layout = QVBoxLayout(root)

        # Two-row toolbar keeps controls readable at smaller window sizes.
        top = QVBoxLayout()
        capture_controls = QHBoxLayout()
        filter_controls = QHBoxLayout()

        self.open_button = QPushButton("Open PCAP / PCAPNG")
        self.open_button.clicked.connect(self.open_capture)
        capture_controls.addWidget(self.open_button)

        capture_controls.addWidget(QLabel("Interface"))
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(110)
        self.refresh_interfaces()
        capture_controls.addWidget(self.interface_combo)

        self.bpf_input = QLineEdit()
        self.bpf_input.setPlaceholderText("BPF capture filter (optional)")
        self.bpf_input.setMinimumWidth(140)
        self.bpf_input.setMaximumWidth(260)
        capture_controls.addWidget(self.bpf_input, 1)

        self.start_live_button = QPushButton("Start Live")
        self.start_live_button.clicked.connect(self.start_live_capture)
        capture_controls.addWidget(self.start_live_button)

        self.stop_live_button = QPushButton("Stop")
        self.stop_live_button.clicked.connect(self.stop_live_capture)
        self.stop_live_button.setEnabled(False)
        capture_controls.addWidget(self.stop_live_button)

        filter_controls.addWidget(QLabel("Display filter"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText(
            "e.g. dns or tcp and port 443"
        )
        self.filter_input.returnPressed.connect(self.apply_filter)
        filter_controls.addWidget(self.filter_input, 1)

        apply_button = QPushButton("Apply")
        apply_button.clicked.connect(self.apply_filter)
        filter_controls.addWidget(apply_button)

        top.addLayout(capture_controls)
        top.addLayout(filter_controls)
        layout.addLayout(top)

        self.status = QLabel(
            "Open an authorized PCAP or PCAPNG capture to begin."
        )
        self.status.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.status)

        self.stats_label = QLabel(
            "Live stats | Packets/sec: 0 | Throughput: 0 B/s | "
            "Protocols: — | Queue drops: 0"
        )
        self.stats_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.stats_label)

        # Main tabs
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)

        # Packets tab
        packets_tab = QWidget()
        packets_layout = QVBoxLayout(packets_tab)

        packet_splitter = QSplitter(Qt.Orientation.Vertical)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "No.",
            "Time",
            "Source",
            "Destination",
            "Protocol",
            "Length",
            "Info",
        ])
        self.table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.table.setAlternatingRowColors(True)
        # The 'No.' column already numbers the rows.
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(
            self.show_selected_packet
        )
        packet_header = self.table.horizontalHeader()
        packet_header.setStretchLastSection(True)

        from PySide6.QtWidgets import QHeaderView
        packet_header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        packet_header.setSectionResizeMode(
            6, QHeaderView.ResizeMode.Stretch
        )
        self.table.setColumnWidth(0, 65)
        self.table.setColumnWidth(1, 155)
        self.table.setColumnWidth(2, 180)
        self.table.setColumnWidth(3, 180)
        self.table.setColumnWidth(4, 100)
        self.table.setColumnWidth(5, 80)

        packet_splitter.addWidget(self.table)

        # Decoded packet details
        detail_widget = QWidget()
        detail_layout = QVBoxLayout(detail_widget)

        detail_bar = QHBoxLayout()
        detail_bar.addWidget(QLabel("Decoded packet layers"))

        self.payload_toggle = QCheckBox(
            "Show bounded raw payload preview (sensitive)"
        )
        self.payload_toggle.stateChanged.connect(
            self.show_selected_packet
        )
        detail_bar.addWidget(self.payload_toggle)
        detail_layout.addLayout(detail_bar)

        self.details = QTreeWidget()
        self.details.setColumnCount(2)
        self.details.setHeaderLabels([
            "Field / Layer",
            "Decoded value",
        ])
        self.details.setAlternatingRowColors(True)
        self.details.setUniformRowHeights(True)
        self.details.setColumnWidth(0, 240)
        self.details.setRootIsDecorated(True)
        self.details.setWordWrap(False)
        detail_layout.addWidget(self.details)

        packet_splitter.addWidget(detail_widget)
        packet_splitter.setSizes([430, 250])
        packets_layout.addWidget(packet_splitter)

        self.tabs.addTab(packets_tab, "Packets")

        # Network Storyline tab
        storyline_tab = QWidget()
        storyline_layout = QVBoxLayout(storyline_tab)

        storyline_layout.addWidget(QLabel(
            "Chronological observations derived from captured packets. "
            "Select an event to inspect its evidence packet."
        ))

        self.storyline_table = QTableWidget(0, 5)
        self.storyline_table.setHorizontalHeaderLabels([
            "Time",
            "Event",
            "Description",
            "Evidence packets",
            "Endpoints",
        ])
        self.storyline_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.storyline_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.storyline_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.storyline_table.setAlternatingRowColors(True)
        self.storyline_table.itemSelectionChanged.connect(
            self.show_selected_storyline_event
        )
        self.storyline_table.horizontalHeader().setStretchLastSection(
            True
        )
        storyline_layout.addWidget(self.storyline_table)

        self.tabs.addTab(storyline_tab, "Network Storyline")

        # Anomalies tab
        anomalies_tab = QWidget()
        anomalies_layout = QVBoxLayout(anomalies_tab)
        anomalies_layout.addWidget(QLabel(
            "Heuristic indicators of unusual traffic. Alerts are not "
            "proof of malicious activity."
        ))

        self.anomaly_table = QTableWidget(0, 6)
        self.anomaly_table.setHorizontalHeaderLabels([
            "Time",
            "Alert",
            "Severity",
            "Observed",
            "Threshold",
            "Evidence packet",
        ])
        self.anomaly_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.anomaly_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.anomaly_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.anomaly_table.setAlternatingRowColors(True)
        self.anomaly_table.itemSelectionChanged.connect(
            self.show_selected_anomaly
        )
        self.anomaly_table.cellClicked.connect(
            lambda _row, _column: self.show_selected_anomaly()
        )
        self.anomaly_table.horizontalHeader().setStretchLastSection(True)
        anomalies_layout.addWidget(self.anomaly_table)

        self.tabs.addTab(anomalies_tab, "Anomalies")

        # Application styling
        self.setStyleSheet("""
            QMainWindow, QDialog, QMessageBox {
                background: #20242b;
            }
            QWidget {
                color: #e6e6e6;
                font-size: 10pt;
            }
            QLineEdit, QTextEdit, QTableWidget, QTreeWidget {
                background: #171a20;
                color: #e6e6e6;
                border: 1px solid #3b414b;
                selection-background-color: #315a85;
                selection-color: #ffffff;
            }
            QTableWidget, QTreeWidget {
                alternate-background-color: #222731;
            }
            QTableCornerButton::section {
                background: #303640;
                border: 1px solid #454c57;
            }
            QPushButton:disabled {
                color: #6f7580;
            }
            QComboBox {
                background-color: #303640;
                color: #ffffff;
                border: 1px solid #505865;
                border-radius: 4px;
                padding: 5px 8px;
                min-height: 20px;
            }
            QComboBox QAbstractItemView {
                background-color: #20242b;
                color: #ffffff;
                selection-background-color: #315a85;
                selection-color: #ffffff;
                border: 1px solid #505865;
                outline: 0;
            }
            QHeaderView::section {
                background: #303640;
                color: #ffffff;
                padding: 5px;
                border: 1px solid #454c57;
            }
            QPushButton {
                background: #303640;
                padding: 6px 10px;
                border: 1px solid #505865;
                border-radius: 4px;
            }
            QPushButton:hover {
                background: #3b4654;
            }
            QTabWidget::pane {
                border: 1px solid #3b414b;
            }
            QTabBar::tab {
                background: #303640;
                padding: 8px 14px;
            }
            QTabBar::tab:selected {
                background: #315a85;
            }
            QCheckBox {
                spacing: 6px;
            }
        """)

        self.setCentralWidget(root)

    def refresh_interfaces(self):
        """Refresh the available network interface list."""
        current = self.interface_combo.currentText()
        self.interface_combo.clear()

        try:
            interfaces = available_interfaces()
        except Exception as exc:
            self.status.setText(f"Could not list interfaces: {exc}")
            return

        self.interface_combo.addItems(interfaces)
        if current:
            index = self.interface_combo.findText(current)
            if index >= 0:
                self.interface_combo.setCurrentIndex(index)

    def start_live_capture(self):
        """Start live capture without blocking the GUI."""
        if self.live_worker is not None and self.live_worker.isRunning():
            return

        interface = self.interface_combo.currentText().strip()
        if not interface:
            QMessageBox.warning(
                self, "No interface", "Select a network interface first."
            )
            return

        # Check first, so a failed start does not discard the loaded packets.
        try:
            check_capture_access(interface, self.bpf_input.text())
        except Exception as exc:
            message = f"Live capture failed: {type(exc).__name__}: {exc}"
            self.status.setText(message)
            if isinstance(exc, (PermissionError, FileNotFoundError)):
                message += (
                    "\n\nLive capture needs dumpcap and permission to use it. "
                    "See 'Live-capture permissions' in the README. "
                    "Opening PCAP files works without it."
                )
            QMessageBox.warning(self, "Cannot start live capture", message)
            return

        self._history_limit_reached = False
        self._live_capture_error = None
        self.packets = []
        self.visible_indices = []
        self.storyline_events = []
        self.live_packets_seen = 0
        self._stats_interval_packets = 0
        self._stats_interval_bytes = 0
        self._stats_interval_started = time.monotonic()
        self._protocol_counts.clear()
        self.anomaly_detector.reset()
        self.anomaly_alerts.clear()
        self.anomaly_table.setRowCount(0)
        self.stats_label.setText(
            "Live stats | Packets/sec: 0 | Throughput: 0 B/s | "
            "Protocols: — | Queue drops: 0"
        )
        self.live_mode = True
        self.filter_input.clear()
        self.table.setRowCount(0)
        self.storyline_table.setRowCount(0)
        self.details.clear()

        self.live_worker = LiveCaptureWorker(
            interface=interface,
            bpf_filter=self.bpf_input.text(),
            parent=self,
        )
        self.live_worker.capture_started.connect(
            lambda: self.status.setText(
                f"Live capture running on {interface}"
            )
        )
        self.live_worker.capture_error.connect(self.on_live_capture_error)
        self.live_worker.finished.connect(self.on_live_thread_finished)

        self.start_live_button.setEnabled(False)
        self.stop_live_button.setEnabled(True)
        self.open_button.setEnabled(False)
        self.interface_combo.setEnabled(False)
        self.bpf_input.setEnabled(False)

        self.live_timer.start()
        self.stats_timer.start()
        self.status.setText(f"Starting live capture on {interface}...")
        self.live_worker.start()

    def stop_live_capture(self):
        """Ask the live worker to stop."""
        if self.live_worker is not None and self.live_worker.isRunning():
            self.stop_live_button.setEnabled(False)
            self.status.setText("Stopping live capture...")
            self.live_worker.stop_capture()

    def on_live_capture_error(self, message: str):
        """Preserve capture failures until the next session starts."""
        self._live_capture_error = message
        self.status.setText(message)

    def drain_live_packets(self):
        """Process one batch of queued packets; return True if any were read."""
        worker = self.live_worker
        if worker is None or self._history_limit_reached:
            return False

        batch = worker.drain_packets(1000)
        if not batch:
            return False

        expression = self.filter_input.text().strip()
        added_rows = 0

        for packet in batch:
            if len(self.packets) >= self.max_live_packets:
                self._history_limit_reached = True
                worker.stop_capture()
                break

            index = len(self.packets)
            self.packets.append(packet)
            self.live_packets_seen += 1
            packet_size = len(bytes(packet))
            self._stats_interval_packets += 1
            self._stats_interval_bytes += packet_size

            if packet.haslayer("DNS"):
                protocol = "DNS"
            elif packet.haslayer("TCP"):
                protocol = "TCP"
            elif packet.haslayer("UDP"):
                protocol = "UDP"
            elif packet.haslayer("ICMP") or packet.haslayer("ICMPv6"):
                protocol = "ICMP"
            elif packet.haslayer("ARP"):
                protocol = "ARP"
            elif packet.haslayer("IPv6"):
                protocol = "IPv6"
            elif packet.haslayer("IP"):
                protocol = "IPv4"
            else:
                protocol = "Other"
            self._protocol_counts[protocol] += 1

            # Analyze every captured packet, regardless of display filter.
            alerts = self.anomaly_detector.update(
                packet, packet_number=index + 1
            )

            for alert in alerts:
                self._add_anomaly_alert(alert, index + 1)

            if expression:
                try:
                    if not matches_filter(packet, expression):
                        continue
                except Exception as exc:
                    self.status.setText(f"Display filter error: {exc}")
                    continue

            self.visible_indices.append(index)
            row_data = packet_summary(packet, index)
            row = self.table.rowCount()
            self.table.insertRow(row)

            values = [
                row_data["number"],
                row_data["time"],
                row_data["source"],
                row_data["destination"],
                row_data["protocol"],
                row_data["length"],
                row_data["info"],
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignRight
                        | Qt.AlignmentFlag.AlignVCenter
                    )
                self.table.setItem(row, column, item)

            added_rows += 1

        # Measure columns once; doing it every tick freezes long captures.
        if added_rows and self.table.rowCount() == added_rows:
            self.table.resizeColumnsToContents()

        self.status.setText(
            f"Live capture | Received: {self.live_packets_seen:,} | "
            f"Stored: {len(self.packets):,} | "
            f"Displayed: {len(self.visible_indices):,} | "
            f"Queue drops: {worker.dropped_packets:,}"
        )
        return True

    def _add_anomaly_alert(self, alert, packet_number: int):
        """Add a heuristic alert and its evidence packet to the table."""
        timestamp = datetime.now().astimezone().strftime("%H:%M:%S")
        record = {
            "time": timestamp,
            "kind": alert.kind,
            "severity": alert.severity,
            "observed": alert.observed,
            "threshold": alert.threshold,
            "packet_number": packet_number,
            "evidence_packets": list(alert.evidence_packets),
            "message": alert.message,
        }
        self.anomaly_alerts.append(record)

        row = self.anomaly_table.rowCount()
        self.anomaly_table.insertRow(row)
        values = [
            record["time"],
            record["kind"].replace("_", " ").title(),
            record["severity"].title(),
            record["observed"],
            record["threshold"],
            record["packet_number"],
        ]

        for column, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            evidence = record["evidence_packets"]
            tooltip = record["message"]
            if evidence:
                tooltip += "\nEvidence packets: " + ", ".join(
                    str(number) for number in evidence
                )
            item.setToolTip(tooltip)
            self.anomaly_table.setItem(row, column, item)

        self.anomaly_table.scrollToBottom()

    def show_selected_anomaly(self):
        """Navigate from an anomaly finding to its first evidence packet."""
        row = self.anomaly_table.currentRow()
        if row < 0 or row >= len(self.anomaly_alerts):
            return

        record = self.anomaly_alerts[row]
        evidence = record["evidence_packets"]
        packet_number = evidence[0] if evidence else record["packet_number"]
        packet_index = int(packet_number) - 1

        if not 0 <= packet_index < len(self.packets):
            return

        self.tabs.setCurrentIndex(0)

        if packet_index not in self.visible_indices:
            self.filter_input.clear()
            self.populate_table(list(range(len(self.packets))))

        try:
            row_index = self.visible_indices.index(packet_index)
        except ValueError:
            return

        self.table.selectRow(row_index)
        self.table.scrollToItem(self.table.item(row_index, 0))
        self.show_selected_packet()

    def update_live_stats(self):
        """Update the live capture statistics display."""
        now = time.monotonic()
        elapsed = max(now - self._stats_interval_started, 0.001)
        packets_per_second = self._stats_interval_packets / elapsed
        bytes_per_second = self._stats_interval_bytes / elapsed

        protocol_text = ", ".join(
            f"{name}: {count}"
            for name, count in self._protocol_counts.most_common(6)
        ) or "—"

        worker = self.live_worker
        queue_drops = worker.dropped_packets if worker is not None else 0

        self.stats_label.setText(
            f"Live stats | Packets/sec: {packets_per_second:.1f} | "
            f"Throughput: {bytes_per_second / 1024:.1f} KiB/s | "
            f"Protocols: {protocol_text} | Queue drops: {queue_drops:,}"
        )

        self._stats_interval_packets = 0
        self._stats_interval_bytes = 0
        self._stats_interval_started = now

    def on_live_thread_finished(self):
        """Re-enable controls after the worker has fully exited."""
        # Empty the whole queue, not just one batch.
        while self.drain_live_packets():
            pass
        self.live_timer.stop()
        self.stats_timer.stop()
        self.update_live_stats()

        self.start_live_button.setEnabled(True)
        self.stop_live_button.setEnabled(False)
        self.open_button.setEnabled(True)
        self.interface_combo.setEnabled(True)
        self.bpf_input.setEnabled(True)

        if self.live_mode:
            self.storyline_events = build_network_storyline(self.packets)
            self.populate_storyline()

            queue_drops = (
                self.live_worker.dropped_packets
                if self.live_worker is not None
                else 0
            )
            if self._live_capture_error:
                self.status.setText(
                    f"{self._live_capture_error} | "
                    f"Stored {len(self.packets):,} packets | "
                    f"Queue drops: {queue_drops:,}"
                )
            else:
                self.status.setText(
                    f"Live capture finished | Stored {len(self.packets):,} "
                    f"packets | Queue drops: {queue_drops:,}"
                )
            if self._history_limit_reached:
                self.status.setText(
                    f"History limit reached ({self.max_live_packets:,}); "
                    "capture stopped."
                )

    def closeEvent(self, event):
        """Do not destroy the window while the capture thread is running."""
        worker = self.live_worker
        if worker is not None and worker.isRunning():
            worker.stop_capture()
            self.status.setText("Waiting for live capture to stop...")
            if not worker.wait(3000):
                event.ignore()
                return
        event.accept()

    def open_capture(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Open packet capture",
            str(Path.home()),
            "Packet captures (*.pcap *.pcapng *.cap);;All files (*)",
        )

        if not filename:
            return

        try:
            packets = load_capture(filename)
        except Exception as exc:
            QMessageBox.critical(
                self,
                "Capture error",
                f"Could not load capture:\n{exc}",
            )
            return

        self.packets = list(packets)
        # Alerts from an earlier live session would point at the wrong packets.
        self.live_mode = False
        self.anomaly_detector.reset()
        self.anomaly_alerts.clear()
        self.anomaly_table.setRowCount(0)
        self.visible_indices = list(range(len(self.packets)))
        self.filter_input.clear()

        # Build storyline from the original capture so evidence packet
        # numbers remain stable even when the packet table is filtered.
        self.storyline_events = build_network_storyline(self.packets)

        self.populate_table(self.visible_indices)
        self.populate_storyline()

        self.status.setText(
            f"Loaded {len(self.packets):,} packets from "
            f"{Path(filename).name}"
        )

        if not self.packets:
            self.details.clear()

    def apply_filter(self):
        expression = self.filter_input.text().strip()

        try:
            if not expression:
                indices = list(range(len(self.packets)))
            else:
                indices = [
                    index
                    for index, packet in enumerate(self.packets)
                    if matches_filter(packet, expression)
                ]
        except FilterError as exc:
            QMessageBox.warning(
                self,
                "Invalid display filter",
                str(exc),
            )
            return
        except Exception as exc:
            QMessageBox.warning(
                self,
                "Filter error",
                f"Could not apply filter:\n{exc}",
            )
            return

        self.populate_table(indices)
        self.status.setText(
            f"Showing {len(indices):,} of {len(self.packets):,} packets"
        )

    def populate_table(self, indices: list[int]):
        self.visible_indices = list(indices)

        self.table.blockSignals(True)
        try:
            self.table.setRowCount(0)

            for index in self.visible_indices:
                row_data = packet_summary(self.packets[index], index)
                row = self.table.rowCount()
                self.table.insertRow(row)

                values = [
                    row_data["number"],
                    row_data["time"],
                    row_data["source"],
                    row_data["destination"],
                    row_data["protocol"],
                    row_data["length"],
                    row_data["info"],
                ]

                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))

                    if column == 0:
                        item.setTextAlignment(
                            Qt.AlignmentFlag.AlignRight
                            | Qt.AlignmentFlag.AlignVCenter
                        )

                    self.table.setItem(row, column, item)

            self.table.resizeColumnsToContents()
            self.table.clearSelection()
            self.table.setCurrentCell(-1, -1)
        finally:
            self.table.blockSignals(False)

        self.details.clear()

    def populate_storyline(self):
        self.storyline_table.blockSignals(True)
        try:
            self.storyline_table.setRowCount(0)

            for event_index, event in enumerate(self.storyline_events):
                row = self.storyline_table.rowCount()
                self.storyline_table.insertRow(row)

                timestamp = float(event.get("time", 0.0))
                evidence = event.get("packets", [])

                try:
                    time_text = datetime.fromtimestamp(
                        timestamp, tz=timezone.utc
                    ).strftime("%H:%M:%S.%f")[:-3]
                except (ValueError, OverflowError, OSError):
                    time_text = "Unknown"

                values = [
                    time_text,
                    event.get("type", "Observation"),
                    event.get("description", ""),
                    ", ".join(str(number) for number in evidence),
                    (
                        f"{event.get('source', '')} → "
                        f"{event.get('destination', '')}"
                    ),
                ]

                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        event_index,
                    )
                    self.storyline_table.setItem(row, column, item)

            self.storyline_table.resizeColumnsToContents()
        finally:
            self.storyline_table.blockSignals(False)

    def show_selected_storyline_event(self):
        row = self.storyline_table.currentRow()
        if row < 0:
            return

        item = self.storyline_table.item(row, 0)
        if item is None:
            return

        event_index = item.data(Qt.ItemDataRole.UserRole)
        if event_index is None:
            return

        event = self.storyline_events[int(event_index)]
        evidence = event.get("packets", [])

        if not evidence:
            return

        # Evidence packet numbers are one-based.
        packet_index = int(evidence[0]) - 1
        if not 0 <= packet_index < len(self.packets):
            return

        self.tabs.setCurrentIndex(0)

        if packet_index not in self.visible_indices:
            self.filter_input.clear()
            self.populate_table(list(range(len(self.packets))))

        try:
            row_index = self.visible_indices.index(packet_index)
        except ValueError:
            return

        self.table.selectRow(row_index)
        self.table.scrollToItem(self.table.item(row_index, 0))
        self.show_selected_packet()

    def populate_details_tree(self, detail: str):
        """Convert decoded layer text into a safe expandable tree."""
        self.details.clear()
        layer_item = None

        for line in detail.splitlines():
            if line.startswith("Layer: "):
                layer_name = line.removeprefix("Layer: ").strip()
                layer_item = QTreeWidgetItem([layer_name, ""])
                self.details.addTopLevelItem(layer_item)

            elif line.startswith("Raw:"):
                raw_item = QTreeWidgetItem([
                    "Raw payload",
                    "Omitted from layer details",
                ])
                self.details.addTopLevelItem(raw_item)
                layer_item = None

            elif line.startswith("  ") and layer_item is not None:
                field_text = line.strip()

                if ": " in field_text:
                    field_name, value = field_text.split(": ", 1)
                else:
                    field_name, value = field_text, ""

                layer_item.addChild(
                    QTreeWidgetItem([field_name, value])
                )

            elif line.strip():
                self.details.addTopLevelItem(
                    QTreeWidgetItem([line.strip(), ""])
                )

        self.details.expandAll()
        self.details.resizeColumnToContents(0)

    def show_selected_packet(self, *_):
        row = self.table.currentRow()

        if row < 0 or row >= len(self.visible_indices):
            self.details.clear()
            return

        packet = self.packets[self.visible_indices[row]]
        self.populate_details_tree(packet_layers(packet))

        # Raw payload is displayed only after explicit opt-in.
        if self.payload_toggle.isChecked():
            preview = payload_preview(packet, 256)
            payload_item = QTreeWidgetItem([
                "Opt-in payload preview",
                "Maximum 256 bytes",
            ])
            self.details.addTopLevelItem(payload_item)

            for preview_line in preview.splitlines():
                payload_item.addChild(
                    QTreeWidgetItem(["Preview", preview_line])
                )

            payload_item.setExpanded(True)


def main():
    app = QApplication.instance() or QApplication(sys.argv)
    window = PacketScopeWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
