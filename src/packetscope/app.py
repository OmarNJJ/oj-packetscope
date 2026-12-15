"""PySide6 desktop interface for offline packet inspection."""
from __future__ import annotations

import sys
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QSplitter, QTableWidget, QTableWidgetItem,
    QTextEdit, QVBoxLayout, QWidget, QCheckBox,
)
from scapy.packet import Packet
from .analysis import packet_layers, packet_summary, payload_preview
from .capture import load_capture
from .filters import FilterError, matches_filter


class PacketScopeWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("O J PacketScope")
        self.resize(1180, 760)
        self.packets: list[Packet] = []
        self.visible_indices: list[int] = []

        root = QWidget()
        layout = QVBoxLayout(root)
        top = QHBoxLayout()
        self.open_button = QPushButton("Open PCAP / PCAPNG")
        self.open_button.clicked.connect(self.open_capture)
        top.addWidget(self.open_button)
        top.addWidget(QLabel("Display filter"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("e.g. dns or tcp and port 443")
        self.filter_input.returnPressed.connect(self.apply_filter)
        top.addWidget(self.filter_input, 1)
        apply_button = QPushButton("Apply")
        apply_button.clicked.connect(self.apply_filter)
        top.addWidget(apply_button)
        layout.addLayout(top)

        self.status = QLabel("Open an authorized PCAP or PCAPNG capture to begin.")
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.status)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.itemSelectionChanged.connect(self.show_selected_packet)
        self.table.horizontalHeader().setStretchLastSection(True)
        splitter.addWidget(self.table)

        detail_widget = QWidget()
        detail_layout = QVBoxLayout(detail_widget)
        detail_bar = QHBoxLayout()
        detail_bar.addWidget(QLabel("Decoded packet layers"))
        self.payload_toggle = QCheckBox("Show bounded raw payload preview (sensitive)")
        self.payload_toggle.stateChanged.connect(self.show_selected_packet)
        detail_bar.addWidget(self.payload_toggle)
        detail_layout.addLayout(detail_bar)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        detail_layout.addWidget(self.details)
        splitter.addWidget(detail_widget)
        splitter.setSizes([430, 250])
        layout.addWidget(splitter, 1)

        self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow { background: #111827; color: #e5e7eb; }
            QWidget { color: #e5e7eb; font-size: 13px; }
            QLineEdit, QTextEdit, QTableWidget {
                background: #0b1220; color: #e5e7eb; border: 1px solid #374151;
                selection-background-color: #1d4ed8;
            }
            QPushButton { background: #1d4ed8; padding: 8px 12px; border-radius: 5px; }
            QPushButton:hover { background: #2563eb; }
            QHeaderView::section { background: #1f2937; padding: 6px; border: 0; }
        """)

    def open_capture(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open capture", "", "Capture files (*.pcap *.pcapng *.cap);;All files (*)"
        )
        if not path:
            return
        try:
            self.packets = load_capture(path)
        except Exception as exc:
            QMessageBox.critical(self, "Could not open capture", f"Failed to read capture:\n{exc}")
            return
        self.filter_input.clear()
        self.populate_table(list(range(len(self.packets))))
        self.status.setText(f"{Path(path).name} — {len(self.packets)} packets loaded (limit: 100,000).")

    def apply_filter(self):
        try:
            indices = [i for i, packet in enumerate(self.packets) if matches_filter(packet, self.filter_input.text())]
        except FilterError as exc:
            QMessageBox.warning(self, "Invalid display filter", str(exc))
            return
        self.populate_table(indices)
        self.status.setText(f"Showing {len(indices)} of {len(self.packets)} packets.")

    def populate_table(self, indices: list[int]):
        self.visible_indices = indices
        self.table.setRowCount(0)
        for index in indices:
            row_data = packet_summary(self.packets[index], index)
            row = self.table.rowCount()
            self.table.insertRow(row)
            values = [row_data["number"], row_data["time"], row_data["source"], row_data["destination"],
                      row_data["protocol"], row_data["length"], row_data["info"]]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(row, column, item)
        self.table.resizeColumnsToContents()
        self.details.clear()

    def show_selected_packet(self, *_):
        row = self.table.currentRow()
        if row < 0 or row >= len(self.visible_indices):
            self.details.clear()
            return
        packet = self.packets[self.visible_indices[row]]
        detail = packet_layers(packet)
        if self.payload_toggle.isChecked():
            detail += "\n\n[Opt-in payload preview, maximum 256 bytes]\n" + payload_preview(packet, 256)
        self.details.setPlainText(detail)


def main():
    app = QApplication.instance() or QApplication(sys.argv)
    window = PacketScopeWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
