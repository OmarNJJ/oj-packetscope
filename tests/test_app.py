import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetscope import app as app_module
from packetscope import loader as loader_module
from packetscope.analysis import payload_preview
from packetscope.capture import load_capture
from packetscope.filters import matches_filter


@pytest.fixture
def window():
    application = QApplication.instance() or QApplication([])
    result = app_module.PacketScopeWindow()
    yield result
    result.close()
    application.processEvents()


def finish_loading(window):
    assert window.loader.wait(10000)
    QApplication.processEvents()


class FakeWorker:
    dropped_packets = 0

    def __init__(self, count):
        self.queued = [IP() / TCP() for _ in range(count)]

    def drain_packets(self, limit):
        batch, self.queued = self.queued[:limit], self.queued[limit:]
        return batch

    def stop_capture(self):
        pass

    def isRunning(self):
        return False


def test_http_filter_and_preview_on_loaded_capture(tmp_path):
    path = tmp_path / "http.pcap"
    wrpcap(str(path), [IP() / TCP(dport=80) / Raw(b"GET / HTTP/1.1\r\n\r\n")])
    packet = load_capture(path)[0]
    assert matches_filter(packet, "http")
    assert "GET / HTTP/1.1" in payload_preview(packet)


def test_stopping_keeps_all_queued_packets(window):
    window.live_worker = FakeWorker(3500)
    window.live_mode = True
    window.on_live_thread_finished()
    assert len(window.packets) == 3500


def test_history_limit_message_is_kept(window):
    window.max_live_packets = 10
    window.live_worker = FakeWorker(50)
    window.live_mode = True
    window.on_live_thread_finished()
    assert len(window.packets) == 10
    assert "History limit reached" in window.status.text()


def test_refused_capture_keeps_loaded_packets(window, monkeypatch):
    def refuse(*_):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(app_module, "check_capture_access", refuse)
    monkeypatch.setattr(QMessageBox, "warning", lambda *_: None)
    window.packets = [IP()]
    window.interface_combo.addItem("test0")
    window.interface_combo.setCurrentText("test0")
    window.start_live_capture()
    assert len(window.packets) == 1
    assert window.live_worker is None


def test_opening_a_file_clears_old_alerts(window, monkeypatch, tmp_path):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [IP() / TCP()])
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *_: (str(path), "")
    )
    window.anomaly_alerts.append({"old": True})
    window.anomaly_table.setRowCount(1)
    window.open_capture()
    finish_loading(window)
    assert window.anomaly_alerts == []
    assert window.anomaly_table.rowCount() == 0


def test_opened_file_gets_anomaly_alerts(window, monkeypatch, tmp_path):
    packets = [IP() / TCP(flags="S", sport=1000 + n) for n in range(40)]
    for n, packet in enumerate(packets):
        packet.time = 1000 + n / 100
    path = tmp_path / "burst.pcap"
    wrpcap(str(path), packets)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *_: (str(path), "")
    )
    window.open_capture()
    assert not window.open_button.isEnabled()
    finish_loading(window)

    assert window.open_button.isEnabled()
    assert window.table.rowCount() == 40
    assert window.anomaly_alerts[0]["kind"] == "tcp_syn_burst"
    window.anomaly_table.selectRow(0)
    assert window.table.currentIndex().row() == 0
    assert window.details.topLevelItemCount() > 0


def test_bad_file_reports_error(window, monkeypatch, tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"not a capture")
    errors = []
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *_: (str(path), "")
    )
    monkeypatch.setattr(QMessageBox, "critical", lambda *a: errors.append(a[2]))
    window.open_capture()
    finish_loading(window)
    assert errors and window.open_button.isEnabled()


@pytest.mark.parametrize("count, partial", [(3, False), (4, True)])
def test_partial_load_is_reported(
    window, monkeypatch, tmp_path, count, partial
):
    path = tmp_path / "many.pcap"
    wrpcap(str(path), [IP() / TCP() for _ in range(count)])
    warnings = []
    monkeypatch.setattr(loader_module, "MAX_FILE_PACKETS", 3)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *_: (str(path), "")
    )
    monkeypatch.setattr(QMessageBox, "warning", lambda *a: warnings.append(a))
    window.open_capture()
    finish_loading(window)

    assert len(window.packets) == 3
    assert bool(warnings) is partial
    assert ("PARTIAL" in window.status.text()) is partial
    window.apply_filter()
    assert ("PARTIAL" in window.status.text()) is partial
