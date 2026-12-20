"""Background worker using dumpcap for authorized live packet capture."""
from __future__ import annotations

import queue
import shutil
import subprocess
import tempfile
import threading

from PySide6.QtCore import QThread, Signal
from scapy.all import get_if_list
from scapy.packet import Packet
from scapy.utils import PcapNgReader


MAX_QUEUED_PACKETS = 5000


def available_interfaces() -> list[str]:
    """Return network interface names available to Scapy."""
    return sorted(get_if_list())


class LiveCaptureWorker(QThread):
    """Capture packets from dumpcap's PCAPNG output stream."""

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
        self._process: subprocess.Popen | None = None
        self._process_lock = threading.Lock()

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
        """Read each captured packet once from dumpcap's PCAPNG stream."""
        process = None

        # Keep diagnostic output separate from the packet stream.
        with tempfile.TemporaryFile(mode="w+b") as error_log:
            try:
                dumpcap = shutil.which("dumpcap")
                if not dumpcap:
                    raise RuntimeError(
                        "dumpcap was not found. Install Wireshark's dumpcap helper."
                    )

                command = [
                    dumpcap,
                    "-q",
                    "-Q",
                    "-i", self.interface,
                    "-w", "-",
                ]
                if self.bpf_filter:
                    command.extend(["-f", self.bpf_filter])

                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=error_log,
                    bufsize=0,
                )

                with self._process_lock:
                    self._process = process

                if process.stdout is None:
                    raise RuntimeError("Could not open dumpcap's output stream.")

                # Check for an immediate startup failure before reading the stream.
                if process.poll() is not None:
                    error_log.seek(0)
                    details = error_log.read().decode(errors="replace").strip()
                    raise RuntimeError(
                        f"dumpcap exited during startup: "
                        f"{details or 'no error details'}"
                    )

                self.capture_started.emit()

                # PcapNgReader consumes the stream incrementally; it does not
                # reopen a file or rescan packets already delivered.
                with PcapNgReader(process.stdout) as reader:
                    for packet in reader:
                        if self._stop_requested.is_set():
                            break
                        self._queue_packet(packet)

                if not self._stop_requested.is_set():
                    return_code = process.wait()
                    if return_code != 0:
                        error_log.seek(0)
                        details = error_log.read().decode(
                            errors="replace"
                        ).strip()
                        raise RuntimeError(
                            f"dumpcap exited with status {return_code}: "
                            f"{details or 'no error details'}"
                        )

            except Exception as exc:
                if not self._stop_requested.is_set():
                    self.capture_error.emit(
                        f"Live capture failed: {type(exc).__name__}: {exc}"
                    )

            finally:
                if process is not None:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)

                    if process.stdout is not None:
                        process.stdout.close()

                with self._process_lock:
                    self._process = None

                self.capture_stopped.emit()

    def stop_capture(self) -> None:
        """Request shutdown and unblock the streaming reader."""
        self._stop_requested.set()

        with self._process_lock:
            process = self._process

        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
