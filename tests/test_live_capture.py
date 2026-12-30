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


def test_available_interfaces_uses_scapy(monkeypatch):
    monkeypatch.setattr(
        live_capture, "get_if_list", lambda: ["lo", "ens37", "ens33"]
    )

    assert live_capture.available_interfaces() == ["ens33", "ens37", "lo"]


def test_async_sniffer_receives_interface_filter_and_callback(monkeypatch):
    captured = {}

    class FakeSniffer:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.running = False
            self.exception = None
            self.thread = None

        def start(self):
            self.running = True

        def stop(self, join=True):
            captured["stop_join"] = join
            self.running = False

        def join(self):
            captured["joined"] = True

    monkeypatch.setattr(live_capture, "AsyncSniffer", FakeSniffer)

    worker = LiveCaptureWorker("lo", bpf_filter="tcp port 443")
    errors = []
    started = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_started.connect(lambda: started.append(True))
    worker.capture_stopped.connect(lambda: stopped.append(True))

    # End the fake capture immediately after the worker observes startup.
    original_wait = worker._stop_requested.wait

    def stop_after_start(timeout):
        worker._sniffer.running = False
        return original_wait(0)

    monkeypatch.setattr(worker._stop_requested, "wait", stop_after_start)
    worker.run()

    assert captured["iface"] == "lo"
    assert captured["filter"] == "tcp port 443"
    assert captured["store"] is False
    assert callable(captured["prn"])
    assert started == [True]
    assert stopped == [True]
    assert errors == []


def test_empty_filter_is_passed_as_none(monkeypatch):
    captured = {}

    class FakeSniffer:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.running = False
            self.exception = None
            self.thread = None

        def start(self):
            self.running = True

        def stop(self, join=True):
            self.running = False

        def join(self):
            pass

    monkeypatch.setattr(live_capture, "AsyncSniffer", FakeSniffer)
    worker = LiveCaptureWorker("lo", "   ")

    monkeypatch.setattr(
        worker._stop_requested, "wait", lambda timeout: (
            setattr(worker._sniffer, "running", False) or False
        )
    )
    worker.run()

    assert captured["filter"] is None


def test_sniffer_start_failure_reports_error_and_stops(monkeypatch):
    class FakeSniffer:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise OSError("simulated capture permission failure")

    monkeypatch.setattr(live_capture, "AsyncSniffer", FakeSniffer)

    worker = LiveCaptureWorker("lo")
    errors = []
    started = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_started.connect(lambda: started.append(True))
    worker.capture_stopped.connect(lambda: stopped.append(True))

    worker.run()

    assert len(errors) == 1
    assert "simulated capture permission failure" in errors[0]
    assert stopped == [True]
    assert started == []


def test_sniffer_callback_queues_packet(monkeypatch):
    captured = {}

    class FakeSniffer:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.running = False
            self.exception = None
            self.thread = None

        def start(self):
            self.running = True
            self.running = False

        def stop(self, join=True):
            self.running = False

        def join(self):
            pass

    monkeypatch.setattr(live_capture, "AsyncSniffer", FakeSniffer)
    worker = LiveCaptureWorker("lo")
    packet = Ether() / IP() / TCP(dport=443)

    worker._queue_packet(packet)
    packets = worker.drain_packets()

    assert len(packets) == 1
    assert packets[0].haslayer(TCP)
    assert packets[0][TCP].dport == 443


def test_stop_capture_stops_active_sniffer():
    class FakeSniffer:
        def __init__(self):
            self.running = True
            self.stop_called = False

        def stop(self, join=True):
            self.stop_called = True
            self.running = False

    worker = LiveCaptureWorker("lo")
    sniffer = FakeSniffer()
    with worker._sniffer_lock:
        worker._sniffer = sniffer

    worker.stop_capture()

    assert worker._stop_requested.is_set()
    assert sniffer.stop_called


def test_async_sniffer_thread_failure_reports_error(monkeypatch):
    class FakeThread:
        def is_alive(self):
            return False

    class FakeSniffer:
        def __init__(self, **kwargs):
            self.running = False
            self.exception = None
            self.thread = FakeThread()

        def start(self):
            self.running = True
            self.exception = PermissionError(
                1, "Operation not permitted"
            )

        def join(self):
            pass

        def stop(self, join=True):
            self.running = False

    monkeypatch.setattr(live_capture, "AsyncSniffer", FakeSniffer)

    worker = LiveCaptureWorker("lo")
    errors = []
    started = []
    stopped = []
    worker.capture_error.connect(errors.append)
    worker.capture_started.connect(lambda: started.append(True))
    worker.capture_stopped.connect(lambda: stopped.append(True))

    worker.run()

    assert len(errors) == 1
    assert "PermissionError" in errors[0]
    assert "Operation not permitted" in errors[0]
    assert started == []
    assert stopped == [True]
