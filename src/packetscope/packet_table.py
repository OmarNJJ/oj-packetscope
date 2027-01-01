"""Packet table that only decodes the rows Qt actually draws."""
from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtWidgets import QTableView

from .analysis import packet_summary


HEADERS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
KEYS = ("number", "time", "source", "destination", "protocol", "length", "info")


class PacketTableModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.packets = []
        self.indices: list[int] = []
        self._cache: dict[int, dict] = {}

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.indices)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        horizontal = orientation == Qt.Orientation.Horizontal
        if horizontal and role == Qt.ItemDataRole.DisplayRole:
            return HEADERS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() == 0:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        number = self.indices[index.row()]
        row = self._cache.get(number)
        if row is None:
            row = self._cache[number] = packet_summary(
                self.packets[number], number
            )
        return str(row[KEYS[index.column()]])

    def show(self, packets, indices):
        """Replace the displayed rows."""
        self.beginResetModel()
        if packets is not self.packets:
            self._cache.clear()
        self.packets = packets
        self.indices = list(indices)
        self.endResetModel()

    def append(self, packets, indices):
        """Add rows for packets appended to the current list."""
        if packets is not self.packets:
            self.show(packets, self.indices)
        if not indices:
            return
        first = len(self.indices)
        self.beginInsertRows(QModelIndex(), first, first + len(indices) - 1)
        self.indices.extend(indices)
        self.endInsertRows()


class PacketTableView(QTableView):
    def rowCount(self) -> int:
        return self.model().rowCount()
