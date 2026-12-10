"""Capture sources. Each one is an iterable of scapy packets.

Live sources also yield None about twice a second when no packet arrived, so the
engine can advance its clock (SYN timeouts, per-second rules) during quiet periods.

  PcapFileSource      - a .pcap / .pcapng file (repeatable experiments)
  LiveSource          - a local interface via scapy (needs Npcap on Windows; root on Linux)
  PipeSource          - any command that writes a pcap stream to stdout
  WslTcpdumpSource    - tcpdump running inside WSL, streamed to Windows (the lab setup)
  ReplaySource        - a pcap played back in real time as if it were live (demos, UI work, tests)
"""

from __future__ import annotations

import os
import queue
import shlex
import subprocess
import threading
import time
from collections import deque

from .packet import ensure_scapy_layers

_END = object()


class PcapFileSource:
    live = False

    def __init__(self, path: str):
        self.path = path
        self.description = f"pcap:{path}"
        self._reader = None

    @property
    def progress(self) -> float | None:
        """Fraction of the file read so far (None before reading starts)."""
        reader = self._reader
        try:
            size = os.path.getsize(self.path)
            return min(1.0, reader.f.tell() / size) if reader is not None and size else None
        except (OSError, ValueError, AttributeError):
            return None

    def __iter__(self):
        from scapy.utils import PcapReader

        ensure_scapy_layers()
        with PcapReader(self.path) as reader:
            self._reader = reader
            try:
                for pkt in reader:
                    yield pkt
            finally:
                self._reader = None

    def close(self) -> None:
        pass


class ReplaySource:
    """Play a pcap back in real time: each packet is re-stamped with the current time, keeping the
    original gaps divided by `speed`. Yields None while waiting so the engine keeps its clock moving.
    With speed > 1 the gaps shrink, so packet and byte rates are `speed` times the original ones."""
    live = True
    heartbeat_interval = 0.5

    def __init__(self, path: str, speed: float = 1.0, loop: bool = False):
        if not speed > 0:
            raise ValueError("replay speed must be > 0")
        self.path, self.speed, self.loop = path, float(speed), loop
        self.description = f"replay:{path}" + (f" x{speed:g}" if speed != 1 else "") + (" loop" if loop else "")
        self._closed = threading.Event()

    def __iter__(self):
        from scapy.utils import PcapReader

        ensure_scapy_layers()
        try:
            reader = PcapReader(self.path)
        except Exception as exc:
            raise RuntimeError(f"could not start {self.description}: {exc}") from exc
        offset = None           # wall time minus scaled capture time
        last_out = 0.0
        while True:
            sent = 0
            with reader:
                for pkt in reader:
                    if self._closed.is_set():
                        return
                    orig = float(pkt.time)
                    if offset is None:
                        offset = time.time() - orig / self.speed
                    due = max(orig / self.speed + offset, last_out)
                    while True:
                        wait = due - time.time()
                        if wait <= 0:
                            break
                        if self._closed.wait(min(wait, self.heartbeat_interval)):
                            return
                        if due - time.time() > 0:
                            yield None
                    pkt.time = last_out = max(due, last_out)
                    sent += 1
                    yield pkt
            if not self.loop or sent == 0:
                return
            # next round: continue one second after the last packet
            with PcapReader(self.path) as probe:
                first = next(iter(probe), None)
            if first is None:
                return
            offset = last_out + 1.0 - float(first.time) / self.speed
            reader = PcapReader(self.path)

    def close(self) -> None:
        self._closed.set()


class _ThreadedSource:
    """A producer thread puts packets on a queue; iteration yields them (or None as a heartbeat)."""
    live = True
    heartbeat_interval = 0.5

    def __init__(self, max_queue: int = 200_000):
        self.q: queue.Queue = queue.Queue(maxsize=max_queue)
        self.dropped = 0
        self.error: str | None = None
        self._closed = threading.Event()

    def _put(self, pkt) -> None:
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            self.dropped += 1   # the analyzer is too slow; count it rather than block capture

    def _finish(self, error: str | None = None) -> None:
        if error and not self.error:
            self.error = error
        while True:
            try:
                self.q.put(_END, timeout=0.5)
                return
            except queue.Full:
                if self._closed.is_set():
                    return

    def start(self) -> None:
        raise NotImplementedError

    def health(self) -> str | None:
        """Return an error message if the producer died without saying so."""
        return None

    def __iter__(self):
        ensure_scapy_layers()
        try:
            self.start()
        except Exception as exc:
            raise RuntimeError(f"could not start {self.description}: {exc}") from exc
        while True:
            try:
                item = self.q.get(timeout=self.heartbeat_interval)
            except queue.Empty:
                problem = None if self._closed.is_set() else self.health()
                if problem:
                    raise RuntimeError(problem)
                yield None
                continue
            if item is _END:
                break
            yield item
        if self.error:
            raise RuntimeError(self.error)

    def close(self) -> None:
        self._closed.set()


class LiveSource(_ThreadedSource):
    """Capture from a local interface with scapy (Npcap on Windows, libpcap on Linux)."""

    def __init__(self, iface: str, bpf: str | None = None):
        super().__init__()
        self.iface, self.bpf = iface, bpf
        self.description = f"live:{iface}" + (f" filter={bpf}" if bpf else "")
        self._sniffer = None

    def start(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        self._sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf, prn=self._put, store=False)
        self._sniffer.start()

    def health(self) -> str | None:
        thread = getattr(self._sniffer, "thread", None)
        if thread is not None and not thread.is_alive():
            detail = getattr(self._sniffer, "exception", None)
            return (f"live capture on {self.iface!r} stopped" + (f": {detail}" if detail else "")
                    + " (check the interface name with `python -m analyzer interfaces`; on Windows Npcap "
                      "and an Administrator terminal are needed)")
        return None

    def close(self) -> None:
        super().close()
        if self._sniffer is not None and self._sniffer.running:
            try:
                self._sniffer.stop()
            except Exception:
                pass


class PipeSource(_ThreadedSource):
    """Run a command that writes a pcap stream to stdout and read packets from it."""

    def __init__(self, cmd: list[str], description: str | None = None):
        super().__init__()
        self.cmd = cmd
        self.description = description or "pipe:" + " ".join(shlex.quote(c) for c in cmd)
        self.proc: subprocess.Popen | None = None
        self.stderr_tail: deque = deque(maxlen=20)

    def start(self) -> None:
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     stdin=subprocess.DEVNULL)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stderr_thread.start()
        threading.Thread(target=self._read_packets, daemon=True).start()

    def _read_stderr(self) -> None:
        with self.proc.stderr:
            for line in iter(self.proc.stderr.readline, b""):
                self.stderr_tail.append(line.decode("utf-8", "replace").rstrip())

    def _read_packets(self) -> None:
        from scapy.utils import PcapReader

        error = None
        try:
            reader = PcapReader(self.proc.stdout)
            for pkt in reader:
                if self._closed.is_set():
                    break
                self._put(pkt)
        except EOFError:
            pass
        except Exception as exc:  # e.g. the command printed an error instead of a pcap header
            if not self._closed.is_set():
                error = f"capture command failed: {exc}"
        try:
            self.proc.stdout.close()
        except OSError:
            pass
        if self.proc.poll() is None and not self._closed.is_set():
            self.proc.wait()
        self._stderr_thread.join(timeout=2)
        code = self.proc.returncode
        if error is None and code not in (0, None) and not self._closed.is_set():
            error = f"capture command exited with code {code}"
        if error and self.stderr_tail:
            error += " | " + " / ".join(self.stderr_tail)
        self._finish(error)

    def close(self) -> None:
        super().close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class WslTcpdumpSource(PipeSource):
    """tcpdump inside WSL (as root, no password needed) streaming to this process."""

    def __init__(self, iface: str, bpf: str | None = None, distro: str | None = None, snaplen: int = 0):
        cmd = ["wsl"]
        if distro:
            cmd += ["-d", distro]
        cmd += ["-u", "root", "-e", "tcpdump", "-i", iface, "-U", "-w", "-", "-s", str(snaplen)]
        if bpf:
            cmd.append(bpf)
        super().__init__(cmd, description=f"wsl:{distro or 'default'}:{iface}" + (f" filter={bpf}" if bpf else ""))


def list_interfaces() -> list[dict]:
    """Interfaces scapy can capture on (on Windows this needs Npcap).

    The default-route interface (the one carrying this machine's traffic) comes first, then
    connected ones, then disconnected ones. scapy's get_working_ifaces() is not used: on some
    Windows machines it returns nothing even though capturing works.
    """
    from scapy.all import conf  # importing scapy.all loads the platform interface list

    default = getattr(conf.iface, "name", str(conf.iface))
    out = []
    for iface in conf.ifaces.values():
        if not iface.is_valid():
            continue
        flags = str(getattr(iface, "flags", "") or "")
        ip = getattr(iface, "ip", None) or None
        out.append({"name": iface.name, "description": getattr(iface, "description", "") or "",
                    "ip": ip, "mac": getattr(iface, "mac", None) or None,
                    "default": iface.name == default,
                    "connected": "DISCONNECTED" not in flags and bool(ip) and not ip.startswith("169.254.")})
    out.sort(key=lambda i: (not i["default"], not i["connected"], i["name"].lower()))
    return out
