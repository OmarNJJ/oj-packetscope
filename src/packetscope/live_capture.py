"""Background worker for live capture through dumpcap.

dumpcap holds the capture privileges and writes packets to a pipe, so the
PacketScope process itself runs as a normal user.
"""
from __future__ import annotations

import os
import queue
import shutil
import subprocess
import tempfile
import threading

from PySide6.QtCore import QThread, Signal
from scapy.all import get_if_list
from scapy.packet import Packet
from scapy.utils import PcapReader


MAX_QUEUED_PACKETS = 5000
DUMPCAP_PATHS = ("/usr/bin/dumpcap", "/usr/local/bin/dumpcap")


def available_interfaces() -> list[str]:
    """Return network interface names available to Scapy."""
    return sorted(get_if_list())


def find_dumpcap() -> str:
    """Return the dumpcap path, or raise explaining why it cannot be used."""
    path = shutil.which("dumpcap")
    if path:
        return path
    # shutil.which skips files this user may not execute.
    if any(os.path.exists(candidate) for candidate in DUMPCAP_PATHS):
        raise PermissionError("You are not allowed to run dumpcap.")
    raise FileNotFoundError("dumpcap is not installed.")


def _command(interface: str, bpf_filter: str) -> list[str]:
    command = [find_dumpcap(), "-i", interface]
    if bpf_filter.strip():
        command += ["-f", bpf_filter.strip()]
    return command


def check_capture_access(interface: str, bpf_filter: str = "") -> None:
    """Raise if dumpcap cannot capture with these settings."""
    base = _command(interface, "")
    checks = [base + ["-L"]]  # Listing link types opens the interface.
    if bpf_filter.strip():
        checks.append(_command(interface, bpf_filter) + ["-d"])

    for command in checks:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=10
        )
        # Some dumpcap versions exit with 0 for an invalid filter with -d.
        invalid = "invalid capture filter" in result.stderr.lower()
        if result.returncode or invalid:
            message = result.stderr.strip() or "dumpcap failed."
            if "permission" in message.lower():
                raise PermissionError(message)
            raise RuntimeError(message)


class LiveCaptureWorker(QThread):
    """Read packets from a dumpcap process."""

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
        """Run dumpcap and read its output until stopped or it exits."""
        process = None
        # A file, not a pipe, so dumpcap can never block on its messages.
        errors = tempfile.TemporaryFile()
        try:
            # -w - writes to stdout; -P selects the classic pcap format.
            command = _command(self.interface, self.bpf_filter)
            command += ["-q", "-P", "-w", "-"]
            with self._process_lock:
                if self._stop_requested.is_set():
                    return
                process = subprocess.Popen(
                    command, stdout=subprocess.PIPE, stderr=errors
                )
                self._process = process

            # This returns once dumpcap has opened the interface.
            with PcapReader(process.stdout) as reader:
                self.capture_started.emit()
                for packet in reader:
                    self._queue_packet(packet)

            if not self._stop_requested.is_set():
                process.wait(timeout=5)
                raise RuntimeError("dumpcap stopped unexpectedly.")
        except Exception as exc:
            if not self._stop_requested.is_set():
                errors.seek(0)
                detail = errors.read().decode(errors="replace").strip()
                self.capture_error.emit(
                    f"Live capture failed: {type(exc).__name__}: "
                    f"{detail or exc}"
                )
        finally:
            with self._process_lock:
                self._process = None
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                process.stdout.close()
            errors.close()
            self.capture_stopped.emit()

    def stop_capture(self) -> None:
        """Ask dumpcap to stop; the reader then reaches end of file."""
        self._stop_requested.set()
        with self._process_lock:
            if self._process is not None and self._process.poll() is None:
                self._process.terminate()
