import io

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from packetscope import live_capture
from packetscope.live_capture import LiveCaptureWorker


def test_queue_overflow_counts_discarded_packets(monkeypatch):
    monkeypatch.setattr(live_capture, "MAX_QUEUED_PACKETS", 2)
    worker = LiveCaptureWorker("lo")
    packets = [
        Ether() / IP() / TCP(dport=80),
        Ether() / IP() / TCP(dport=443),
        Ether() / IP() / TCP(dport=22),
    ]
    for packet in packets:
        worker._queue_packet(packet)

    assert worker.dropped_packets == 1
    assert len(worker.drain_packets()) == 2
    assert worker.dropped_packets == 1
    assert worker.drain_packets() == []


def test_drain_packets_respects_limit():
    worker = LiveCaptureWorker("lo")
    for _ in range(4):
        worker._queue_packet(Ether() / IP() / TCP())

    assert len(worker.drain_packets(limit=2)) == 2
    assert len(worker.drain_packets(limit=1)) == 1
    assert len(worker.drain_packets()) == 1


@pytest.mark.parametrize("limit", [0, -1])
def test_drain_packets_rejects_nonpositive_limits(limit):
    worker = LiveCaptureWorker("lo")
    worker._queue_packet(Ether() / IP() / TCP())

    assert worker.drain_packets(limit=limit) == []
    assert len(worker.drain_packets()) == 1


def test_available_interfaces_uses_scapy(monkeypatch):
    monkeypatch.setattr(
        live_capture, "get_if_list", lambda: ["lo", "ens37", "ens33"]
    )

    assert live_capture.available_interfaces() == ["ens33", "ens37", "lo"]


class FakeProcess:
    def __init__(self, output):
        self.stdout = io.BytesIO(output)
        self.terminated = False

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        self.terminated = True


def run_worker(monkeypatch, output, bpf_filter="", stderr=b""):
    commands = []

    def popen(command, stdout, stderr):
        commands.append(command)
        stderr.write(error_text)
        return FakeProcess(output)

    error_text = stderr
    monkeypatch.setattr(live_capture, "find_dumpcap", lambda: "dumpcap")
    monkeypatch.setattr(live_capture.subprocess, "Popen", popen)
    worker = LiveCaptureWorker("lo", bpf_filter)
    events = {"errors": [], "started": [], "stopped": []}
    worker.capture_error.connect(events["errors"].append)
    worker.capture_started.connect(lambda: events["started"].append(True))
    worker.capture_stopped.connect(lambda: events["stopped"].append(True))
    worker.run()
    return worker, commands[0], events


def pcap_bytes(tmp_path):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [Ether() / IP() / TCP(dport=443)])
    return path.read_bytes()


def test_packets_are_read_from_dumpcap(monkeypatch, tmp_path):
    worker, command, events = run_worker(
        monkeypatch, pcap_bytes(tmp_path), "tcp port 443"
    )

    assert command[:5] == ["dumpcap", "-i", "lo", "-f", "tcp port 443"]
    assert worker.drain_packets()[0][TCP].dport == 443
    assert events["started"] == [True]
    assert events["stopped"] == [True]
    # dumpcap ending without a stop request is reported.
    assert "stopped unexpectedly" in events["errors"][0]


def test_blank_filter_adds_no_filter_argument(monkeypatch, tmp_path):
    _, command, _ = run_worker(monkeypatch, pcap_bytes(tmp_path), "   ")

    assert "-f" not in command


def test_dumpcap_failure_reports_its_message(monkeypatch):
    _, _, events = run_worker(
        monkeypatch, b"", stderr=b"You do not have permission to capture"
    )

    assert "do not have permission" in events["errors"][0]
    assert events["started"] == []
    assert events["stopped"] == [True]


def test_stop_before_run_starts_no_process(monkeypatch):
    monkeypatch.setattr(live_capture, "find_dumpcap", lambda: "dumpcap")
    monkeypatch.setattr(
        live_capture.subprocess, "Popen",
        lambda *a, **k: pytest.fail("dumpcap must not start"),
    )
    worker = LiveCaptureWorker("lo")
    worker.stop_capture()
    worker.run()


def test_missing_and_forbidden_dumpcap_are_distinguished(monkeypatch):
    monkeypatch.setattr(live_capture.shutil, "which", lambda _: None)
    monkeypatch.setattr(live_capture.os.path, "exists", lambda _: False)
    with pytest.raises(FileNotFoundError):
        live_capture.find_dumpcap()

    monkeypatch.setattr(live_capture.os.path, "exists", lambda _: True)
    with pytest.raises(PermissionError):
        live_capture.find_dumpcap()


def test_invalid_filter_is_rejected_even_with_exit_zero(monkeypatch):
    def run(command, **_):
        text = "Invalid capture filter" if "-d" in command else ""
        return live_capture.subprocess.CompletedProcess(command, 0, "", text)

    monkeypatch.setattr(live_capture, "find_dumpcap", lambda: "dumpcap")
    monkeypatch.setattr(live_capture.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Invalid capture filter"):
        live_capture.check_capture_access("lo", "nonsense")
