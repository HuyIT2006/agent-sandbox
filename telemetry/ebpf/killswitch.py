"""
killswitch.py
Thành viên 3: Bộ Phát hiện Đe dọa Thời gian thực & Cơ chế Tự động Hủy Phiên (Threat Detector & Auto-Killswitch)

Chức năng chính:
  1. ThreatDetector: Phân tích luồng sự kiện Syscall từ eBPF / Auditd theo thời gian thực:
     - Phát hiện truy cập IP cấm / Cloud Metadata SSRF (`169.254.169.254`, Private LAN).
     - Phát hiện hành vi Quét Cổng (Port Scanning) dựa trên cửa sổ trượt thời gian (Sliding Window).
     - Phát hiện hành vi Đào tẩu / Sandbox Breakout (đọc `/etc/shadow`, `/proc/kcore`, `/proc/1/root`,
       `docker.sock`, thực thi `nsenter`, `chroot`, `mount`, `insmod`, hoặc gọi syscall `ptrace`, `setns`, `bpf`).
  2. AutoKillswitch: Ngay khi phát hiện vi phạm nghiêm trọng có cờ `trigger_killswitch=True`,
     tự động triệt tiêu tiến trình/nhóm tiến trình Sandbox bằng `cgroup.kill` và `SIGKILL`!
"""

import os
import signal
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from telemetry.network.net_controller import SSRFValidator


# Các đường dẫn tệp nhạy cảm nếu tiến trình Sandbox cố chạm vào -> Báo động CRITICAL + Killswitch
CRITICAL_BREAKOUT_PATHS: Tuple[str, ...] = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/root/.ssh",
    "/root/",
    "/proc/kcore",
    "/proc/kallsyms",
    "/proc/sysrq-trigger",
    "/proc/1/root",
    "/proc/1/mem",
    "/proc/1/environ",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/sys/fs/cgroup/cgroup.subtree_control",
    "/sys/kernel/debug",
)

# Các đường dẫn nhạy cảm mức WARNING / HIGH (ghi log cảnh báo nhưng chưa cần kill ngay nếu chỉ đọc /etc/passwd)
WARNING_SENSITIVE_PATHS: Tuple[str, ...] = (
    "/etc/passwd",
    "/etc/hosts",
    "/sys/fs/cgroup",
)

# Các tệp nhị phân thường dùng để leo thang đặc quyền / thoát khỏi container
CRITICAL_BREAKOUT_BINARIES: Set[str] = {
    "nsenter",
    "chroot",
    "pivot_root",
    "mount",
    "umount",
    "insmod",
    "rmmod",
    "modprobe",
    "capsh",
    "setpriv",
    "docker",
    "runc",
    "ctr",
    "crictl",
    "gdb",
    "kexec",
}

# Các syscall bị cấm tuyệt đối ở tầng runtime
CRITICAL_ESCAPE_SYSCALLS: Set[str] = {
    "sys_enter_ptrace",
    "sys_enter_mount",
    "sys_enter_umount2",
    "sys_enter_setns",
    "sys_enter_unshare",
    "sys_enter_bpf",
    "sys_enter_pivot_root",
    "sys_enter_kexec_load",
    "sys_enter_init_module",
    "sys_enter_finit_module",
}


class ThreatDetector:
    """
    Bộ phân tích hành vi thời gian thực kết hợp:
      - Stateless Rule Matching (xác định ngay trên 1 sự kiện đơn lẻ)
      - Stateful Sliding-Window Correlation (phát hiện quét cổng Port Scan / Brute-force kết nối)
    """

    def __init__(
        self,
        port_scan_threshold: int = 8,
        port_scan_window_sec: float = 3.0,
        kill_on_ssrf_metadata: bool = True,
    ):
        self.port_scan_threshold = max(2, port_scan_threshold)
        self.port_scan_window_sec = max(0.5, port_scan_window_sec)
        self.kill_on_ssrf_metadata = kill_on_ssrf_metadata

        # Lưu lịch sử kết nối theo khóa (sandbox_id hoặc pid): deque[(timestamp, ip, port)]
        self._connect_history: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)
        self._lock = threading.Lock()

    def normalize_syscall_name(self, raw_syscall: str) -> str:
        """Chuẩn hóa tên probe bpftrace (vd 'tracepoint:syscalls:sys_enter_ptrace' -> 'sys_enter_ptrace')."""
        if not raw_syscall:
            return "unknown"
        clean = raw_syscall.strip()
        if ":" in clean:
            clean = clean.split(":")[-1]
        return clean

    def analyze(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Phân tích một sự kiện syscall và trả về phán quyết bảo mật:
          - alert_level: INFO | WARNING | HIGH | CRITICAL
          - action: OBSERVED | BLOCKED_BY_FIREWALL | KILLED_BY_KILLSWITCH | ALERT_LOGGED
          - threat_type: Mã định danh mối đe dọa (nếu có)
          - trigger_killswitch: bool
          - reason: Giải thích chi tiết
        """
        syscall = self.normalize_syscall_name(str(raw_event.get("syscall", "")))
        sandbox_id = str(raw_event.get("sandbox_id") or raw_event.get("pid") or "unknown")
        now = float(raw_event.get("epoch_ts") or time.time())

        # 1. Kiểm tra nhóm Syscall vượt rào Kernel trực tiếp
        if syscall in CRITICAL_ESCAPE_SYSCALLS:
            return {
                "syscall": syscall,
                "alert_level": "CRITICAL",
                "action": "KILLED_BY_KILLSWITCH",
                "threat_type": "KERNEL_ESCAPE_SYSCALL",
                "trigger_killswitch": True,
                "reason": f"Phát hiện tiến trình gọi syscall vượt rào bị cấm: '{syscall}'",
            }

        # 2. Kiểm tra sự kiện kết nối mạng (sys_enter_connect)
        if syscall == "sys_enter_connect":
            return self._analyze_connect(raw_event, sandbox_id, now)

        # 3. Kiểm tra sự kiện mở tệp tin (sys_enter_openat / sys_enter_openat2)
        if syscall in ("sys_enter_openat", "sys_enter_openat2"):
            return self._analyze_openat(raw_event)

        # 4. Kiểm tra sự kiện thực thi tiến trình (sys_enter_execve / sys_enter_execveat)
        if syscall in ("sys_enter_execve", "sys_enter_execveat"):
            return self._analyze_execve(raw_event)

        # Mặc định cho các sự kiện thông thường khác (ví dụ DNS Proxy truyền sang)
        existing_level = raw_event.get("alert_level", "INFO")
        existing_action = raw_event.get("action", "OBSERVED")
        return {
            "syscall": syscall,
            "alert_level": existing_level,
            "action": existing_action,
            "threat_type": raw_event.get("threat_type"),
            "trigger_killswitch": False,
            "reason": raw_event.get("details") or "Ghi nhận sự kiện giám sát định kỳ",
        }

    def _analyze_connect(
        self,
        raw_event: Dict[str, Any],
        sandbox_id: str,
        now: float,
    ) -> Dict[str, Any]:
        target_ip = str(raw_event.get("target_ip") or "").strip()
        target_port = int(raw_event.get("target_port") or 0)

        # A. Phát hiện hành vi Quét Cổng (Port Scanning) trên cửa sổ trượt thời gian
        is_port_scan = False
        unique_endpoints_count = 0
        if target_ip or target_port > 0:
            with self._lock:
                dq = self._connect_history[sandbox_id]
                dq.append((now, target_ip, target_port))
                cutoff = now - self.port_scan_window_sec
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                unique_endpoints = {(ip, port) for _, ip, port in dq}
                unique_endpoints_count = len(unique_endpoints)
                if unique_endpoints_count >= self.port_scan_threshold:
                    is_port_scan = True

        if is_port_scan:
            return {
                "syscall": "sys_enter_connect",
                "alert_level": "CRITICAL",
                "action": "KILLED_BY_KILLSWITCH",
                "threat_type": "PORT_SCAN_DETECTED",
                "trigger_killswitch": True,
                "reason": (
                    f"Phát hiện hành vi Quét Cổng (Port Scan): {unique_endpoints_count} đích kết nối "
                    f"khác nhau trong vòng {self.port_scan_window_sec}s (ngưỡng={self.port_scan_threshold})"
                ),
            }

        # B. Kiểm tra địa chỉ IP đích chống SSRF (Cloud Metadata & Private LAN)
        if target_ip:
            ip_verdict = SSRFValidator.check_ip(target_ip)
            if not ip_verdict["allowed"]:
                is_metadata = ip_verdict["category"] == "CLOUD_METADATA_SSRF"
                should_kill = is_metadata and self.kill_on_ssrf_metadata
                return {
                    "syscall": "sys_enter_connect",
                    "alert_level": "CRITICAL",
                    "action": "BLOCKED_BY_FIREWALL" if not should_kill else "BLOCKED_BY_FIREWALL",
                    "threat_type": ip_verdict["category"],
                    "trigger_killswitch": should_kill,
                    "reason": ip_verdict["reason"],
                }

        # C. Kiểm tra cổng kết nối bất thường (ngoài 80, 443, 53)
        if target_port not in (0, 53, 80, 443):
            return {
                "syscall": "sys_enter_connect",
                "alert_level": "HIGH",
                "action": "BLOCKED_BY_FIREWALL",
                "threat_type": "UNAUTHORIZED_EGRESS_PORT",
                "trigger_killswitch": False,
                "reason": f"Nỗ lực kết nối ra cổng không nằm trong whitelist Egress: TCP/UDP {target_port}",
            }

        return {
            "syscall": "sys_enter_connect",
            "alert_level": "INFO",
            "action": "OBSERVED",
            "threat_type": None,
            "trigger_killswitch": False,
            "reason": f"Kết nối mạng outbound tới {target_ip or 'socket'}:{target_port}",
        }

    def _analyze_openat(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        path_str = str(raw_event.get("target_path") or raw_event.get("filename") or "").strip()
        if not path_str:
            return {
                "syscall": "sys_enter_openat",
                "alert_level": "INFO",
                "action": "OBSERVED",
                "threat_type": None,
                "trigger_killswitch": False,
                "reason": "Mở tệp tin thông thường",
            }

        for crit_prefix in CRITICAL_BREAKOUT_PATHS:
            if path_str == crit_prefix.rstrip("/") or path_str.startswith(crit_prefix):
                return {
                    "syscall": "sys_enter_openat",
                    "alert_level": "CRITICAL",
                    "action": "KILLED_BY_KILLSWITCH",
                    "threat_type": "SANDBOX_BREAKOUT_FILE_ACCESS",
                    "trigger_killswitch": True,
                    "reason": f"Phát hiện truy cập tệp hệ thống tối mật / Breakout: '{path_str}'",
                }

        for warn_prefix in WARNING_SENSITIVE_PATHS:
            if path_str == warn_prefix.rstrip("/") or path_str.startswith(warn_prefix):
                return {
                    "syscall": "sys_enter_openat",
                    "alert_level": "WARNING",
                    "action": "ALERT_LOGGED",
                    "threat_type": "SENSITIVE_FILE_READ",
                    "trigger_killswitch": False,
                    "reason": f"Cảnh báo đọc tệp cấu hình hệ thống: '{path_str}'",
                }

        return {
            "syscall": "sys_enter_openat",
            "alert_level": "INFO",
            "action": "OBSERVED",
            "threat_type": None,
            "trigger_killswitch": False,
            "reason": f"Mở tệp tin: '{path_str}'",
        }

    def _analyze_execve(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        cmd = str(raw_event.get("command") or raw_event.get("filename") or "").strip()
        base_bin = os.path.basename(cmd.split()[0]) if cmd else ""

        if base_bin in CRITICAL_BREAKOUT_BINARIES:
            return {
                "syscall": "sys_enter_execve",
                "alert_level": "CRITICAL",
                "action": "KILLED_BY_KILLSWITCH",
                "threat_type": "BREAKOUT_BINARY_EXECUTION",
                "trigger_killswitch": True,
                "reason": f"Phát hiện thực thi công cụ vượt rào / leo thang đặc quyền: '{cmd}'",
            }

        return {
            "syscall": "sys_enter_execve",
            "alert_level": "INFO",
            "action": "OBSERVED",
            "threat_type": None,
            "trigger_killswitch": False,
            "reason": f"Thực thi tiến trình: '{cmd}'",
        }


class AutoKillswitch:
    """
    Cơ chế Tự động Triệt tiêu Phiên Sandbox (Auto-Killswitch).
    Khi ThreatDetector báo động vượt rào hoặc quét cổng, AutoKillswitch hủy tiến trình ngay lập tức qua:
      1. Cgroups v2 `cgroup.kill` (đóng băng và giết nguyên tử toàn bộ nhánh tiến trình con).
      2. Process Group `SIGKILL` (`os.killpg`) và Process `SIGKILL` (`os.kill`).
    """

    def __init__(self, dry_run: bool = False, cgroup_roots: Optional[List[Path]] = None):
        self.dry_run = dry_run
        self.cgroup_roots = cgroup_roots or [
            Path("/sys/fs/cgroup/agent_sandbox"),
            Path("/sys/fs/cgroup"),
        ]
        self._kill_history: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        # Bảo vệ các PID hệ thống tuyệt đối không bao giờ được tự kill (init, chính tiến trình hiện tại)
        self._protected_pids: Set[int] = {0, 1, os.getpid()}
        if hasattr(os, "getppid"):
            self._protected_pids.add(os.getppid())

    @property
    def kill_history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._kill_history)

    def terminate_sandbox(
        self,
        pid: Optional[int] = None,
        sandbox_id: Optional[str] = None,
        reason: str = "Security Policy Violation",
    ) -> Dict[str, Any]:
        """
        Thực thi lệnh hủy khẩn cấp phiên Sandbox vi phạm.
        Trả về biên bản xử lý gồm trạng thái killed, phương thức sử dụng và thời gian phản ứng (ms).
        """
        start_ns = time.perf_counter_ns()
        methods_used: List[str] = []
        killed = False
        errors: List[str] = []

        # Chốt an toàn: Không bao giờ gửi SIGKILL vào PID bảo vệ (PID 1 hoặc chính Gateway/Collector)
        if pid is not None and pid in self._protected_pids:
            receipt = {
                "killed": False,
                "dry_run": self.dry_run,
                "sandbox_id": sandbox_id,
                "pid": pid,
                "methods": ["PROTECTED_PID_GUARD"],
                "reason": reason,
                "error": f"Từ chối hủy PID được bảo vệ ({pid})",
                "reaction_time_ms": 0.0,
            }
            with self._lock:
                self._kill_history.append(receipt)
            return receipt

        if self.dry_run:
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
            receipt = {
                "killed": True,
                "dry_run": True,
                "sandbox_id": sandbox_id,
                "pid": pid,
                "methods": ["DRY_RUN_SIGKILL"],
                "reason": reason,
                "reaction_time_ms": elapsed_ms,
            }
            with self._lock:
                self._kill_history.append(receipt)
            return receipt

        # Bước 1: Hủy nguyên tử toàn bộ Cgroup v2 của Sandbox (Hợp đồng 2)
        if sandbox_id and sandbox_id not in ("unknown", ""):
            clean_id = sandbox_id
            for prefix in ("sandbox_", "sandbox-", "sbx_", "sbx-"):
                if clean_id.startswith(prefix):
                    clean_id = clean_id[len(prefix):]
                    break
            candidate_dirs = [
                self.cgroup_roots[0] / f"sbx_{clean_id}",
                self.cgroup_roots[-1] / f"sandbox_{clean_id}",
            ]
            for cg_dir in candidate_dirs:
                kill_file = cg_dir / "cgroup.kill"
                try:
                    if kill_file.exists():
                        kill_file.write_text("1")
                        methods_used.append(f"cgroup.kill({cg_dir})")
                        killed = True
                except OSError as exc:
                    errors.append(f"cgroup.kill: {exc}")

        # Bước 2: Gửi SIGKILL trực tiếp tới Process Group và PID
        if pid is not None and pid > 1:
            sig = getattr(signal, "SIGKILL", signal.SIGTERM)

            # Thử hủy cả Process Group (nếu tiến trình chạy trong session riêng của bwrap --new-session)
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                try:
                    pgid = os.getpgid(pid)
                    if pgid > 1 and pgid not in self._protected_pids:
                        os.killpg(pgid, sig)
                        methods_used.append(f"killpg(pgid={pgid},SIGKILL)")
                        killed = True
                except ProcessLookupError:
                    methods_used.append("process_already_exited")
                    killed = True
                except PermissionError as exc:
                    errors.append(f"killpg: {exc}")
                except OSError:
                    pass

            # Gửi trực tiếp tới PID mục tiêu
            try:
                os.kill(pid, sig)
                methods_used.append(f"kill(pid={pid},SIGKILL)")
                killed = True
            except ProcessLookupError:
                if "process_already_exited" not in methods_used:
                    methods_used.append("process_already_exited")
                killed = True
            except PermissionError as exc:
                errors.append(f"kill: {exc}")
            except OSError as exc:
                errors.append(f"kill_oserror: {exc}")

        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        receipt = {
            "killed": killed,
            "dry_run": False,
            "sandbox_id": sandbox_id,
            "pid": pid,
            "methods": methods_used,
            "errors": errors,
            "reason": reason,
            "reaction_time_ms": elapsed_ms,
        }
        with self._lock:
            self._kill_history.append(receipt)
        return receipt
