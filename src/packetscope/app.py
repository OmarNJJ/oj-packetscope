
"""PySide6 desktop interface for offline packet inspection."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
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
from .capture import load_capture
from .filters import FilterError, matches_filter


class PacketScopeWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("O J PacketScope")
        self.resize(1180, 760)

        self.packets: list[Packet] = []
        self.visible_indices: list[int] = []
        self.storyline_events: list[dict] = []

        root = QWidget()
        layout = QVBoxLayout(root)

        # Top controls
        top = QHBoxLayout()

        self.open_button = QPushButton("Open PCAP / PCAPNG")
        self.open_button.clicked.connect(self.open_capture)
        top.addWidget(self.open_button)

        top.addWidget(QLabel("Display filter"))

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText(
            "e.g. dns or tcp and port 443"
        )
        self.filter_input.returnPressed.connect(self.apply_filter)
        top.addWidget(self.filter_input, 1)

        apply_button = QPushButton("Apply")
        apply_button.clicked.connect(self.apply_filter)
        top.addWidget(apply_button)

        layout.addLayout(top)

        self.status = QLabel(
            "Open an authorized PCAP or PCAPNG capture to begin."
        )
        self.status.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.status)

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
        self.table.itemSelectionChanged.connect(
            self.show_selected_packet
        )
        self.table.horizontalHeader().setStretchLastSection(True)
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

        # Application styling
        self.setStyleSheet("""
            QMainWindow {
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
