"""Background worker for direct Scapy live packet capture."""
from __future__ import annotations

import queue
import threading
import time

from PySide6.QtCore import QThread, Signal
from scapy.all import AsyncSniffer, conf, get_if_list
from scapy.packet import Packet


MAX_QUEUED_PACKETS = 5000


def available_interfaces() -> list[str]:
    """Return network interface names available to Scapy."""
    return sorted(get_if_list())


def check_capture_access(interface: str, bpf_filter: str = "") -> None:
    """Raise if a capture socket cannot be opened with these settings."""
    sock = conf.L2listen(iface=interface, filter=bpf_filter.strip() or None)
    sock.close()


class LiveCaptureWorker(QThread):
    """Capture packets directly through Scapy without an external utility."""

    capture_error = Signal(str)
    capture_started = Signal()
    capture_stopped = Signal()

    def __init__(
        self,
        interface: str,
        bpf_filter: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.interface = interface
        self.bpf_filter = bpf_filter.strip()
        self._stop_requested = threading.Event()
        self._packets: queue.Queue[Packet] = queue.Queue(
            maxsize=MAX_QUEUED_PACKETS
        )
        self._drop_lock = threading.Lock()
        self._dropped_packets = 0
        self._sniffer: AsyncSniffer | None = None
        self._sniffer_lock = threading.Lock()

    @property
    def dropped_packets(self) -> int:
        """Number of packets discarded because the queue was full."""
        with self._drop_lock:
            return self._dropped_packets

    def drain_packets(self, limit: int = 1000) -> list[Packet]:
        """Return up to limit queued packets for GUI-thread processing."""
        if limit < 1:
            return []

        packets = []
        for _ in range(limit):
            try:
                packets.append(self._packets.get_nowait())
            except queue.Empty:
                break
        return packets

    def _queue_packet(self, packet: Packet) -> None:
        try:
            self._packets.put_nowait(packet)
        except queue.Full:
            with self._drop_lock:
                self._dropped_packets += 1

    def run(self) -> None:
        """Run Scapy's capture loop until stopped or an error occurs."""
        sniffer = None
        try:
            if self._stop_requested.is_set():
                return

            sniffer = AsyncSniffer(
                iface=self.interface,
                filter=self.bpf_filter or None,
                store=False,
                prn=self._queue_packet,
            )
            with self._sniffer_lock:
                self._sniffer = sniffer

            sniffer.start()

            # Validate Scapy's asynchronous startup before reporting success.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                exception = getattr(sniffer, "exception", None)
                if exception is not None:
                    raise exception

                thread = getattr(sniffer, "thread", None)
                if thread is not None and not thread.is_alive():
                    raise RuntimeError(
                        "Scapy capture thread exited during startup."
                    )

                if sniffer.running and (thread is None or thread.is_alive()):
                    break

                if self._stop_requested.is_set():
                    return

                time.sleep(0.01)
            else:
                if self._stop_requested.is_set():
                    return
                raise RuntimeError(
                    "Scapy capture did not start; check interface and permissions."
                )

            self.capture_started.emit()
            while not self._stop_requested.wait(0.05):
                exception = getattr(sniffer, "exception", None)
                if exception is not None:
                    raise exception

                thread = getattr(sniffer, "thread", None)
                if thread is not None and not thread.is_alive():
                    raise RuntimeError(
                        "Scapy capture thread exited unexpectedly."
                    )

                if not sniffer.running:
                    break
        except Exception as exc:
            if not self._stop_requested.is_set():
                self.capture_error.emit(
                    f"Live capture failed: {type(exc).__name__}: {exc}"
                )

        finally:
            with self._sniffer_lock:
                self._sniffer = None

            if sniffer is not None:
                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop(join=True)
                    elif getattr(sniffer, "thread", None) is not None:
                        sniffer.join()
                except Exception as exc:
                    capture_exception = getattr(
                        sniffer, "exception", None
                    )
                    if (
                        not self._stop_requested.is_set()
                        and capture_exception is None
                    ):
                        self.capture_error.emit(
                            f"Error stopping capture: "
                            f"{type(exc).__name__}: {exc}"
                        )
            self.capture_stopped.emit()

    def stop_capture(self) -> None:
        """Request shutdown of the Scapy capture loop."""
        self._stop_requested.set()

        with self._sniffer_lock:
            sniffer = self._sniffer

        if sniffer is not None:
            try:
                if sniffer.running:
                    sniffer.stop(join=False)
            except Exception:
                # The worker's finally block performs final cleanup.
                pass
