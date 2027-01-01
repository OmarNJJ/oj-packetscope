"""Load and analyse a capture file away from the GUI thread."""
from __future__ import annotations

import threading

from PySide6.QtCore import QThread, Signal

from .analysis import build_network_storyline
from .anomaly import TrafficAnomalyDetector
from .capture import load_capture


class CaptureLoader(QThread):
    # packets, storyline events, [(packet number, alert), ...]
    loaded = Signal(object, object, object)
    failed = Signal(str)

    def __init__(self, path: str, parent=None):
        super().__init__(parent)
        self.path = path
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        try:
            packets = load_capture(self.path, should_stop=self._cancel.is_set)
            detector = TrafficAnomalyDetector()
            alerts = []
            for number, packet in enumerate(packets, 1):
                if self._cancel.is_set():
                    return
                for alert in detector.update(packet, packet_number=number):
                    alerts.append((number, alert))
            events = build_network_storyline(packets)
        except Exception as exc:
            self.failed.emit(str(exc))
            return
        if not self._cancel.is_set():
            self.loaded.emit(packets, events, alerts)
