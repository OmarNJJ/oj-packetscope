import io
import subprocess

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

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


def test_missing_dumpcap_reports_error_and_stops(monkeypatch):
    monkeypatch.setattr(live_capture.shutil, "which", lambda _: None)
    worker = LiveCaptureWorker("lo")
    errors = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_stopped.connect(lambda: stopped.append(True))

    worker.run()

    assert len(errors) == 1
    assert "dumpcap was not found" in errors[0]
    assert stopped == [True]


def test_dumpcap_command_includes_interface_and_filter(monkeypatch):
    captured = {}

    class FakeProcess:
        def __init__(self):
            self.stdout = io.BytesIO(b"")
            self.returncode = 0

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    process = FakeProcess()
    monkeypatch.setattr(
        live_capture.shutil, "which", lambda _: "/usr/bin/dumpcap"
    )

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return process

    monkeypatch.setattr(live_capture.subprocess, "Popen", fake_popen)

    # Avoid parsing an intentionally empty stream in this command test.
    class EmptyReader:
        def __init__(self, stream):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def __iter__(self):
            return iter(())

    monkeypatch.setattr(live_capture, "PcapNgReader", EmptyReader)

    LiveCaptureWorker("eth0", "tcp port 80").run()

    command = captured["command"]
    assert command[0] == "/usr/bin/dumpcap"
    assert command[command.index("-i") + 1] == "eth0"
    assert command[command.index("-w") + 1] == "-"
    assert command[command.index("-f") + 1] == "tcp port 80"
    assert captured["kwargs"]["stdout"] == subprocess.PIPE


def test_empty_filter_is_omitted_from_dumpcap_command(monkeypatch):
    captured = {}

    class FakeProcess:
        def __init__(self):
            self.stdout = io.BytesIO(b"")
            self.returncode = 0

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(
        live_capture.shutil, "which", lambda _: "/usr/bin/dumpcap"
    )

    def fake_popen(command, **kwargs):
        captured["command"] = command
        return FakeProcess()

    monkeypatch.setattr(live_capture.subprocess, "Popen", fake_popen)

    class EmptyReader:
        def __init__(self, stream):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def __iter__(self):
            return iter(())

    monkeypatch.setattr(live_capture, "PcapNgReader", EmptyReader)

    LiveCaptureWorker("eth0", "   ").run()

    assert "-f" not in captured["command"]


def test_dumpcap_stream_failure_reports_error_and_cleans_up(monkeypatch):
    class FakeStdout:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self):
            self.stdout = FakeStdout()
            self.returncode = None
            self.wait_calls = 0

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.wait_calls += 1
            self.returncode = 2
            return self.returncode

        def terminate(self):
            self.returncode = 2

        def kill(self):
            self.returncode = -9

    process = FakeProcess()
    monkeypatch.setattr(
        live_capture.shutil, "which", lambda _: "/usr/bin/dumpcap"
    )
    monkeypatch.setattr(
        live_capture.subprocess, "Popen", lambda *args, **kwargs: process
    )

    class BrokenReader:
        def __init__(self, stream):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def __iter__(self):
            raise OSError("simulated stream failure")

    monkeypatch.setattr(live_capture, "PcapNgReader", BrokenReader)

    worker = LiveCaptureWorker("lo")
    errors = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_stopped.connect(lambda: stopped.append(True))

    worker.run()

    assert len(errors) == 1
    assert "simulated stream failure" in errors[0]
    assert stopped == [True]
    assert process.stdout.closed
    assert process.wait_calls >= 1


def test_dumpcap_nonzero_exit_reports_diagnostic(monkeypatch):
    class FakeStdout:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self):
            self.stdout = FakeStdout()
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 2
            return self.returncode

        def terminate(self):
            self.returncode = 2

        def kill(self):
            self.returncode = -9

    process = FakeProcess()
    diagnostic = b"simulated dumpcap failure"
    monkeypatch.setattr(
        live_capture.shutil, "which", lambda _: "/usr/bin/dumpcap"
    )
    monkeypatch.setattr(
        live_capture.subprocess, "Popen", lambda *args, **kwargs: process
    )

    class EmptyReader:
        def __init__(self, stream):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def __iter__(self):
            return iter(())

    monkeypatch.setattr(live_capture, "PcapNgReader", EmptyReader)
    monkeypatch.setattr(
        live_capture.tempfile,
        "TemporaryFile",
        lambda *args, **kwargs: io.BytesIO(diagnostic),
    )

    worker = LiveCaptureWorker("lo")
    errors = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_stopped.connect(lambda: stopped.append(True))

    worker.run()

    assert len(errors) == 1
    assert "status 2" in errors[0]
    assert "simulated dumpcap failure" in errors[0]
    assert stopped == [True]
    assert process.stdout.closed


def test_stop_capture_terminates_running_process():
    class FakeProcess:
        def __init__(self):
            self.returncode = None
            self.terminate_called = False

        def poll(self):
            return self.returncode

        def terminate(self):
            self.terminate_called = True
            self.returncode = -15

    worker = LiveCaptureWorker("lo")
    process = FakeProcess()
    with worker._process_lock:
        worker._process = process

    worker.stop_capture()

    assert worker._stop_requested.is_set()
    assert process.terminate_called


def test_queue_packet_from_capture_callback():
    worker = LiveCaptureWorker("lo")
    packet = Ether() / IP() / TCP(dport=443)
    worker._queue_packet(packet)

    packets = worker.drain_packets()
    assert len(packets) == 1
    assert packets[0].haslayer(TCP)
    assert packets[0][TCP].dport == 443
