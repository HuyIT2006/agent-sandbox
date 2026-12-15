"""
collector.py
Thành viên 3: Bộ Thu thập Telemetry eBPF / Tracefs & Xuất Nhật ký Kiểm toán JSONL (Hợp đồng 3)

Tuân thủ 100% Hợp đồng 3 (Audit Log & Alert Interface giữa Thành viên 2 ⟷ Thành viên 3):
  - Thu thập sự kiện thời gian thực từ `bpftrace` (`telemetry/ebpf/tracer.bt`), Linux Kernel `tracefs`
    (`/sys/kernel/tracing/trace_pipe`), hoặc luồng sự kiện từ DNS Proxy / Firewall.
  - Chuẩn hóa sang cấu trúc JSON chuẩn Hợp đồng 3:
    {
      "timestamp": "2026-11-17T10:30:15.123Z",
      "sandbox_id": "sbx-a8f19",
      "syscall": "sys_enter_connect",
      "target_ip": "169.254.169.254",
      "target_port": 80,
      "action": "BLOCKED_BY_FIREWALL",
      "alert_level": "CRITICAL"
    }
  - Ghi đồng thời ra tệp Structured JSONL và phát qua Unix Domain Socket (`AF_UNIX`) cho API Gateway.
  - Tích hợp trực tiếp `ThreatDetector` và `AutoKillswitch` để tự động gửi `SIGKILL` khi phát hiện vi phạm.
"""

import datetime
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

from telemetry.ebpf.killswitch import AutoKillswitch, ThreatDetector


DEFAULT_AUDIT_LOG_PATH = Path(tempfile.gettempdir()) / "agent_sandbox_audit.jsonl"
DEFAULT_UNIX_SOCKET_PATH = Path(tempfile.gettempdir()) / "agent_sandbox_audit.sock"
NETNS_REGISTRY_PATH = Path("/tmp/agent_sandbox_netns_registry.json")

# Biểu thức chính quy tương thích ngược với định dạng text cũ của tracer.bt (nếu có)
LEGACY_EXEC_RE = re.compile(r"\[EXEC\]\s+Time:(\d+)\s+PID:(\d+)\s+Comm:(\S+)\s+Command:(.*)")
LEGACY_CONNECT_RE = re.compile(r"\[CONNECT\]\s+Time:(\d+)\s+PID:(\d+)\s+Comm:(\S+)\s+SocketFD:(\d+)")
LEGACY_ALERT_RE = re.compile(r"\[SECURITY ALERT\]\s+PID:(\d+)\s+Comm:(\S+)\s+TRIED OPENING:\s+(.*)")


def format_iso8601_utc(ts: Optional[float] = None) -> str:
    """Định dạng timestamp chuẩn ISO-8601 UTC có hậu tố mili-giây 'Z' theo đúng Hợp đồng 3."""
    dt = datetime.datetime.fromtimestamp(ts if ts is not None else time.time(), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class TelemetryCollector:
    """
    Trung tâm thu thập, phân tích mối đe dọa, kích hoạt Auto-Killswitch và phát hành Audit Logs.
    """

    def __init__(
        self,
        log_path: Optional[str] = None,
        unix_socket_path: Optional[str] = None,
        enable_unix_socket: bool = False,
        detector: Optional[ThreatDetector] = None,
        killswitch: Optional[AutoKillswitch] = None,
        auto_kill: bool = True,
        auto_reset: bool = True,
    ):
        self.log_path = Path(log_path) if log_path else DEFAULT_AUDIT_LOG_PATH
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        self.unix_socket_path = Path(unix_socket_path) if unix_socket_path else DEFAULT_UNIX_SOCKET_PATH
        self.enable_unix_socket = enable_unix_socket

        self.detector = detector or ThreatDetector()
        self.killswitch = killswitch or AutoKillswitch(dry_run=False)
        self.auto_kill = auto_kill
        self.auto_reset = auto_reset

        # Ánh xạ PID / Cgroup / Workspace -> sandbox_id (Hợp đồng 2)
        self._pid_to_sandbox: Dict[int, str] = {}
        self._cgroup_to_sandbox: Dict[int, str] = {}
        self._sandbox_workspaces: Dict[str, str] = {}
        self._subscribers: List[Callable[[Dict[str, Any]], None]] = []

        self._write_lock = threading.Lock()
        self._log_fh = open(self.log_path, "a", encoding="utf-8", buffering=1)
        self._unix_server_sock: Optional[socket.socket] = None
        self._unix_clients: List[socket.socket] = []
        self._unix_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self._bpftrace_proc: Optional[subprocess.Popen] = None
        self._stream_thread: Optional[threading.Thread] = None
        self.events_processed: int = 0
        self.alerts_triggered: int = 0

        if self.enable_unix_socket:
            self.start_unix_socket_server()

    # ==========================================================================
    # 1. ĐĂNG KÝ SANDBOX & SUBSCRIBERS (HỢP ĐỒNG 2 & 3)
    # ==========================================================================
    def register_sandbox(
        self,
        sandbox_id: str,
        pid: Optional[int] = None,
        cgroup_id: Optional[int] = None,
        cgroup_path: Optional[str] = None,
        workspace_path: Optional[str] = None,
    ):
        """Đăng ký định danh phiên Sandbox với PID, Cgroup inode và Workspace để gắn nhãn log & reset."""
        norm_id = sandbox_id if sandbox_id.startswith("sbx-") or sandbox_id.startswith("sbx_") else f"sbx-{sandbox_id}"
        if pid is not None:
            self._pid_to_sandbox[int(pid)] = norm_id
        if cgroup_id is not None:
            self._cgroup_to_sandbox[int(cgroup_id)] = norm_id
        if workspace_path:
            self._sandbox_workspaces[norm_id] = str(workspace_path)
        if cgroup_path:
            p = Path(cgroup_path)
            if p.exists():
                try:
                    inode = p.stat().st_ino
                    self._cgroup_to_sandbox[inode] = norm_id
                except OSError:
                    pass

    def unregister_sandbox(self, sandbox_id: str):
        """Thu hồi toàn bộ ánh xạ PID / Cgroup / Workspace của phiên Sandbox đã kết thúc hoặc bị reset."""
        norm_id = sandbox_id if sandbox_id.startswith("sbx-") or sandbox_id.startswith("sbx_") else f"sbx-{sandbox_id}"
        self._pid_to_sandbox = {k: v for k, v in self._pid_to_sandbox.items() if v not in (sandbox_id, norm_id)}
        self._cgroup_to_sandbox = {k: v for k, v in self._cgroup_to_sandbox.items() if v not in (sandbox_id, norm_id)}
        self._sandbox_workspaces.pop(sandbox_id, None)
        self._sandbox_workspaces.pop(norm_id, None)

    def subscribe(self, callback: Callable[[Dict[str, Any]], None]):
        """Đăng ký hàm callback nhận trực tiếp mỗi bản ghi Audit JSON ngay khi phát sinh."""
        self._subscribers.append(callback)

    def resolve_sandbox_id(self, raw_event: Dict[str, Any]) -> str:
        """Tra cứu sandbox_id từ sự kiện thô dựa trên trường có sẵn, bảng PID, hoặc Cgroup inode."""
        if raw_event.get("sandbox_id"):
            return str(raw_event["sandbox_id"])

        cg_id = raw_event.get("cgroup_id")
        if cg_id is not None and int(cg_id) in self._cgroup_to_sandbox:
            return self._cgroup_to_sandbox[int(cg_id)]

        pid = raw_event.get("pid")
        if pid is not None:
            pid_int = int(pid)
            if pid_int in self._pid_to_sandbox:
                return self._pid_to_sandbox[pid_int]
            # Thử đọc /proc/<pid>/cgroup trên Linux để nhận diện thư mục sbx_<id> của Thành viên 1
            proc_cg = Path(f"/proc/{pid_int}/cgroup")
            if proc_cg.exists():
                try:
                    content = proc_cg.read_text(encoding="utf-8", errors="ignore")
                    match = re.search(r"(?:sbx_|sandbox_)([a-zA-Z0-9_-]+)", content)
                    if match:
                        resolved = f"sbx-{match.group(1)}"
                        self._pid_to_sandbox[pid_int] = resolved
                        return resolved
                except OSError:
                    pass

        return "sbx-untracked"

    # ==========================================================================
    # 2. UNIX DOMAIN SOCKET SERVER (HỢP ĐỒNG 3 STREAMING CHO GATEWAY)
    # ==========================================================================
    def start_unix_socket_server(self) -> bool:
        """
        Mở Unix Domain Socket (AF_UNIX) để Thành viên 2 (API Gateway) có thể kết nối
        và nhận luồng sự kiện JSONL theo thời gian thực.
        """
        if not hasattr(socket, "AF_UNIX"):
            return False
        if self._unix_server_sock is not None:
            return True

        try:
            if self.unix_socket_path.exists():
                self.unix_socket_path.unlink()
        except OSError:
            pass

        try:
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(self.unix_socket_path))
            srv.listen(8)
            srv.settimeout(0.25)
            self._unix_server_sock = srv
        except OSError:
            return False

        self._stop_event.clear()

        def _accept_loop():
            while not self._stop_event.is_set() and self._unix_server_sock is not None:
                try:
                    conn, _ = self._unix_server_sock.accept()
                    conn.setblocking(False)
                    with self._write_lock:
                        self._unix_clients.append(conn)
                except socket.timeout:
                    continue
                except OSError:
                    break

        self._unix_thread = threading.Thread(target=_accept_loop, name="AuditUnixSocketServer", daemon=True)
        self._unix_thread.start()
        return True

    # ==========================================================================
    # 3. XỬ LÝ SỰ KIỆN, KÍCH HOẠT KILLSWITCH & GHI LOG JSONL CHUẨN HỢP ĐỒNG 3
    # ==========================================================================
    def process_event(self, raw_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Chuẩn hóa một sự kiện thô, chạy qua ThreatDetector, kích hoạt Auto-Killswitch nếu cần,
        và xuất bản ghi JSON chuẩn Hợp đồng 3 ra tệp JSONL + Unix Domain Socket.
        """
        # Bỏ qua thông điệp trạng thái khởi động/dừng của bpftrace
        if raw_event.get("event") in ("TRACER_READY", "TRACER_STOPPED"):
            return None

        now = time.time()
        sandbox_id = self.resolve_sandbox_id(raw_event)
        verdict = self.detector.analyze({**raw_event, "sandbox_id": sandbox_id, "epoch_ts": now})

        pid = int(raw_event["pid"]) if raw_event.get("pid") is not None else None
        kill_receipt = None
        reset_receipt = None

        # Kích hoạt Auto-Killswitch (diệt cả cây tiến trình con) & Chuỗi Reset Sandbox ngay lập tức
        if self.auto_kill and verdict.get("trigger_killswitch"):
            kill_receipt = self.killswitch.terminate_sandbox(
                pid=pid,
                sandbox_id=sandbox_id,
                reason=verdict["reason"],
            )
            if self.auto_reset:
                ws_path = self._sandbox_workspaces.get(sandbox_id)
                reset_receipt = self.killswitch.reset_sandbox(
                    sandbox_id=sandbox_id,
                    pid=pid,
                    workspace_path=ws_path,
                    detector=self.detector,
                    reason=verdict["reason"],
                    already_killed_receipt=kill_receipt,
                )
                self.unregister_sandbox(sandbox_id)

        # Xây dựng bản ghi Audit Log tuân thủ nghiêm ngặt schema Hợp đồng 3 trong plan.md
        record: Dict[str, Any] = {
            "timestamp": raw_event.get("timestamp") or format_iso8601_utc(now),
            "sandbox_id": sandbox_id,
            "syscall": verdict["syscall"],
            "target_ip": raw_event.get("target_ip"),
            "target_port": int(raw_event["target_port"]) if raw_event.get("target_port") is not None else None,
            "action": verdict["action"],
            "alert_level": verdict["alert_level"],
        }

        # Bổ sung ngữ cảnh điều tra số (Forensics Metadata) mà không phá vỡ Hợp đồng 3
        if pid is not None:
            record["pid"] = pid
        if raw_event.get("comm"):
            record["comm"] = str(raw_event["comm"])
        if raw_event.get("command"):
            record["command"] = str(raw_event["command"])
        if raw_event.get("target_path"):
            record["target_path"] = str(raw_event["target_path"])
        if raw_event.get("domain"):
            record["domain"] = str(raw_event["domain"])
        if verdict.get("threat_type"):
            record["threat_type"] = verdict["threat_type"]
        record["details"] = verdict["reason"]
        if kill_receipt is not None:
            record["killswitch_triggered"] = True
            record["killswitch_receipt"] = {
                "killed": kill_receipt["killed"],
                "descendant_pids_killed": kill_receipt.get("descendant_pids_killed", []),
                "methods": kill_receipt["methods"],
                "reaction_time_ms": kill_receipt["reaction_time_ms"],
            }
        if reset_receipt is not None:
            record["sandbox_reset"] = {
                "reset_completed": reset_receipt["reset_completed"],
                "sub_processes": reset_receipt["sub_processes"],
                "total_reset_time_ms": reset_receipt["total_reset_time_ms"],
            }

        self._persist_and_publish(record)
        self.events_processed += 1
        if record["alert_level"] in ("HIGH", "CRITICAL"):
            self.alerts_triggered += 1

        return record

    def _persist_and_publish(self, record: Dict[str, Any]):
        json_line = json.dumps(record, ensure_ascii=False) + "\n"
        encoded = json_line.encode("utf-8")

        with self._write_lock:
            # 1. Ghi tuần tự hiệu năng cao vào tệp JSONL đang mở (line-buffered)
            if self._log_fh is not None and not self._log_fh.closed:
                self._log_fh.write(json_line)
            else:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(json_line)

            # 2. Phát tới tất cả client đang lắng nghe trên Unix Domain Socket
            if self._unix_clients:
                alive_clients: List[socket.socket] = []
                for client in self._unix_clients:
                    try:
                        client.sendall(encoded)
                        alive_clients.append(client)
                    except OSError:
                        try:
                            client.close()
                        except OSError:
                            pass
                self._unix_clients = alive_clients

        # 3. Gọi in-memory subscribers
        for cb in list(self._subscribers):
            try:
                cb(record)
            except Exception:
                pass

    # ==========================================================================
    # 4. BỘ PARSER DÒNG DỮ LIỆU TỪ BPFTRACE / TRACEFS
    # ==========================================================================
    def ingest_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Phân tích một dòng dữ liệu đầu ra từ `bpftrace` (hỗ trợ cả JSONL mới lẫn text cũ)
        và đưa vào pipeline xử lý sự kiện.
        """
        stripped = (line or "").strip()
        if not stripped:
            return None

        # 1. Định dạng JSONL chuẩn từ tracer.bt nâng cấp
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                raw_obj = json.loads(stripped)
                return self.process_event(raw_obj)
            except json.JSONDecodeError:
                return None

        # 2. Hỗ trợ tương thích ngược định dạng text cũ
        m_exec = LEGACY_EXEC_RE.match(stripped)
        if m_exec:
            _, pid_s, comm, cmd = m_exec.groups()
            return self.process_event({
                "pid": int(pid_s),
                "comm": comm,
                "syscall": "sys_enter_execve",
                "command": cmd.strip(),
            })

        m_conn = LEGACY_CONNECT_RE.match(stripped)
        if m_conn:
            _, pid_s, comm, fd_s = m_conn.groups()
            return self.process_event({
                "pid": int(pid_s),
                "comm": comm,
                "syscall": "sys_enter_connect",
                "fd": int(fd_s),
            })

        m_alert = LEGACY_ALERT_RE.match(stripped)
        if m_alert:
            pid_s, comm, fname = m_alert.groups()
            return self.process_event({
                "pid": int(pid_s),
                "comm": comm,
                "syscall": "sys_enter_openat",
                "target_path": fname.strip(),
            })

        return None

    def start_bpftrace(self, tracer_path: Optional[str] = None) -> bool:
        """
        Khởi chạy tiến trình `bpftrace -q telemetry/ebpf/tracer.bt` ở chế độ nền
        và tự động thu thập toàn bộ luồng sự kiện kernel.
        """
        if not shutil.which("bpftrace"):
            return False
        if os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() != 0):
            return False

        bt_script = Path(tracer_path) if tracer_path else Path(__file__).parent / "tracer.bt"
        if not bt_script.exists():
            return False

        self._stop_event.clear()
        self._bpftrace_proc = subprocess.Popen(
            ["bpftrace", "-q", str(bt_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        def _reader():
            assert self._bpftrace_proc is not None and self._bpftrace_proc.stdout is not None
            for raw_line in self._bpftrace_proc.stdout:
                if self._stop_event.is_set():
                    break
                self.ingest_line(raw_line)

        self._stream_thread = threading.Thread(target=_reader, name="BpftraceStreamReader", daemon=True)
        self._stream_thread.start()
        return True

    # ==========================================================================
    # 5. TRUY VẤN LOG & ĐO LƯỜNG HIỆU NĂNG OVERHEAD (< 3% CPU)
    # ==========================================================================
    def read_events(
        self,
        sandbox_id: Optional[str] = None,
        min_alert_level: Optional[str] = None,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        """Đọc và lọc danh sách các bản ghi Audit JSONL đã lưu."""
        if not self.log_path.exists():
            return []

        ranking = {"INFO": 0, "WARNING": 1, "HIGH": 2, "CRITICAL": 3}
        min_rank = ranking.get(min_alert_level or "INFO", 0)
        results: List[Dict[str, Any]] = []

        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if sandbox_id and obj.get("sandbox_id") != sandbox_id:
                    continue
                if ranking.get(obj.get("alert_level", "INFO"), 0) < min_rank:
                    continue
                results.append(obj)

        return results[-limit:] if limit > 0 else results

    def benchmark_overhead(self, event_rate_per_sec: int = 500, duration_sec: float = 0.5) -> Dict[str, Any]:
        """
        Đo lường độ trễ xử lý và mức chiếm dụng CPU (% CPU Overhead) của pipeline Telemetry
        ở tốc độ tải thực tế của Sandbox (mặc định 500 syscalls/giây) để kiểm chứng
        Tiêu chí Nghiệm thu tại plan.md: Overhead eBPF / Telemetry < 3% CPU.
        """
        total_events = max(20, int(event_rate_per_sec * duration_sec))
        interval = duration_sec / total_events

        wall_start = time.perf_counter()
        cpu_start = time.process_time()

        for i in range(total_events):
            self.process_event({
                "sandbox_id": "sbx-bench",
                "pid": 99999,
                "comm": "python3",
                "syscall": "sys_enter_execve" if i % 2 == 0 else "sys_enter_openat",
                "command": "/usr/bin/echo" if i % 2 == 0 else None,
                "target_path": "/workspace/data.txt" if i % 2 == 1 else None,
            })
            # Mô phỏng nhịp độ phát sinh syscall thực tế theo thời gian thực
            target_elapsed = (i + 1) * interval
            remaining = target_elapsed - (time.perf_counter() - wall_start)
            if remaining > 0.0005:
                time.sleep(remaining)

        cpu_elapsed = time.process_time() - cpu_start
        wall_elapsed = max(0.001, time.perf_counter() - wall_start)

        cpu_count = os.cpu_count() or 1
        # Tính % CPU trên tổng năng lực host (và cả trên 1 core đơn lẻ)
        host_cpu_overhead_pct = round((cpu_elapsed / (wall_elapsed * cpu_count)) * 100.0, 3)
        single_core_cpu_pct = round((cpu_elapsed / wall_elapsed) * 100.0, 3)
        avg_latency_us = round((cpu_elapsed / total_events) * 1_000_000, 2)

        return {
            "events_tested": total_events,
            "wall_time_sec": round(wall_elapsed, 4),
            "cpu_time_sec": round(cpu_elapsed, 4),
            "avg_event_cpu_us": avg_latency_us,
            "host_cpu_overhead_pct": host_cpu_overhead_pct,
            "single_core_cpu_pct": single_core_cpu_pct,
            "target_max_cpu_pct": 3.0,
            "passed": host_cpu_overhead_pct < 3.0,
        }

    def close(self):
        """Đóng tiến trình bpftrace và giải phóng Unix Domain Socket an toàn."""
        self._stop_event.set()

        if self._bpftrace_proc is not None:
            try:
                self._bpftrace_proc.terminate()
                self._bpftrace_proc.wait(timeout=2)
            except Exception:
                pass
            self._bpftrace_proc = None

        with self._write_lock:
            if self._log_fh is not None and not self._log_fh.closed:
                try:
                    self._log_fh.flush()
                    self._log_fh.close()
                except OSError:
                    pass
                self._log_fh = None

            for client in self._unix_clients:
                try:
                    client.close()
                except OSError:
                    pass
            self._unix_clients.clear()

        if self._unix_server_sock is not None:
            try:
                self._unix_server_sock.close()
            except OSError:
                pass
            self._unix_server_sock = None

        try:
            if self.unix_socket_path.exists():
                self.unix_socket_path.unlink()
        except OSError:
            pass
