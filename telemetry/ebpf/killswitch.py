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

import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from telemetry.network.net_controller import NetworkNamespaceController, SSRFValidator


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

    def reset_sandbox_state(self, sandbox_id: str) -> bool:
        """Xóa sạch bộ đếm trạng thái (cửa sổ trượt Port Scan) của phiên Sandbox khi Reset."""
        with self._lock:
            existed = sandbox_id in self._connect_history
            self._connect_history.pop(sandbox_id, None)
            clean = SelfCleanId(sandbox_id)
            for key in list(self._connect_history.keys()):
                if SelfCleanId(key) == clean:
                    self._connect_history.pop(key, None)
                    existed = True
            return existed


def SelfCleanId(raw_id: Optional[str]) -> str:
    """Chuẩn hóa sandbox_id (bỏ tiền tố 'sandbox_', 'sandbox-', 'sbx_', 'sbx-')."""
    if not raw_id:
        return ""
    clean = str(raw_id).strip()
    for prefix in ("sandbox_", "sandbox-", "sbx_", "sbx-"):
        if clean.startswith(prefix):
            return clean[len(prefix):]
    return clean


class AutoKillswitch:
    """
    Cơ chế Phòng thủ Chủ động & Tự động Reset Phiên Sandbox (Active Defense & Sandbox Reset Pipeline).

    Khi ThreatDetector báo động vượt rào hoặc quét cổng, hệ thống thực thi chuỗi tiến trình con:
      1. [KILL_PROCESS_TREE]  : Đóng băng (SIGSTOP) + Cgroup v2 `cgroup.kill` + Quét đệ quy `/proc`
                                tiêu diệt toàn bộ cây tiến trình con / cháu (kể cả daemon double-fork).
      2. [TEARDOWN_NETNS]     : Cắt đứt và thu hồi Network Namespace, cặp veth và bản ghi DNS/Registry.
      3. [CLEANUP_CGROUP]     : Giải phóng thư mục Cgroup v2 (`sbx_<id>`) sau khi tiến trình con đã tắt sạch.
      4. [WIPE_WORKSPACE]     : Xóa sạch thư mục tạm `/tmp/agent_sbx_<id>` và tệp độc hại rớt lại.
      5. [RESET_SESSION_STATE]: Xóa bộ đếm ThreatDetector / bảng ánh xạ PID cũ, sẵn sàng khởi tạo Sandbox mới.
    """

    def __init__(
        self,
        dry_run: bool = False,
        cgroup_roots: Optional[List[Path]] = None,
        workspace_roots: Optional[List[Path]] = None,
        net_controller: Optional[NetworkNamespaceController] = None,
    ):
        self.dry_run = dry_run
        self.cgroup_roots = cgroup_roots or [
            Path("/sys/fs/cgroup/agent_sandbox"),
            Path("/sys/fs/cgroup"),
        ]
        self.workspace_roots = workspace_roots or [
            Path("/tmp"),
            Path(tempfile.gettempdir()),
        ]
        self.net_controller = net_controller or NetworkNamespaceController()
        self._kill_history: List[Dict[str, Any]] = []
        self._reset_history: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        # Bảo vệ các PID hệ thống tuyệt đối không bao giờ được tự kill (init, chính tiến trình hiện tại)
        self._protected_pids: Set[int] = {0, 1, os.getpid()}
        if hasattr(os, "getppid"):
            self._protected_pids.add(os.getppid())

    @property
    def kill_history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._kill_history)

    @property
    def reset_history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._reset_history)

    # ==========================================================================
    # QUÉT ĐỆ QUY TOÀN BỘ CÂY TIẾN TRÌNH CON / CHÁU (DESCENDANT PROCESS TREE)
    # ==========================================================================
    def discover_descendant_pids(self, root_pid: int) -> List[int]:
        """
        Tìm đệ quy toàn bộ PID của các tiến trình con, cháu... xuất phát từ `root_pid`.
        Bắt được cả các tiến trình con đã tách nhóm (`setsid` / double-fork) để không sót orphan/zombie.
        """
        if root_pid <= 1:
            return []

        descendants: List[int] = []
        visited: Set[int] = {root_pid}

        # Nhánh 1: Trên Linux — quét trực tiếp /proc/<pid>/task/*/children kết hợp bảng PPID từ /proc/*/stat
        proc_root = Path("/proc")
        if os.name == "posix" and proc_root.exists():
            ppid_map: Dict[int, List[int]] = defaultdict(list)

            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                child_pid = int(entry.name)
                stat_file = entry / "stat"
                try:
                    raw_stat = stat_file.read_text(encoding="utf-8", errors="ignore")
                    # Định dạng /proc/[pid]/stat: pid (comm) state ppid ...
                    rparen = raw_stat.rfind(")")
                    if rparen != -1:
                        fields = raw_stat[rparen + 2 :].split()
                        if len(fields) >= 2:
                            ppid = int(fields[1])
                            ppid_map[ppid].append(child_pid)
                except (OSError, ValueError):
                    continue

            queue: Deque[int] = deque([root_pid])
            while queue:
                curr = queue.popleft()
                # Lấy từ cả task/*/children lẫn ppid_map
                direct_children: Set[int] = set(ppid_map.get(curr, []))
                task_dir = proc_root / str(curr) / "task"
                if task_dir.exists():
                    try:
                        for tid_dir in task_dir.iterdir():
                            ch_file = tid_dir / "children"
                            if ch_file.exists():
                                for tok in ch_file.read_text().split():
                                    if tok.isdigit():
                                        direct_children.add(int(tok))
                    except OSError:
                        pass

                for ch in sorted(direct_children):
                    if ch not in visited and ch not in self._protected_pids and ch > 1:
                        visited.add(ch)
                        descendants.append(ch)
                        queue.append(ch)
            return descendants

        # Nhánh 2: Trên Windows / macOS — thử psutil trước, sau đó dùng Win32 CreateToolhelp32Snapshot (stdlib ctypes)
        try:
            import psutil

            parent = psutil.Process(root_pid)
            for child in parent.children(recursive=True):
                if child.pid not in visited and child.pid not in self._protected_pids:
                    visited.add(child.pid)
                    descendants.append(child.pid)
            return descendants
        except Exception:
            pass

        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes

                TH32CS_SNAPPROCESS = 0x00000002

                class PROCESSENTRY32(ctypes.Structure):
                    _fields_ = [
                        ("dwSize", wintypes.DWORD),
                        ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", wintypes.DWORD),
                        ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_char * 260),
                    ]

                k32 = ctypes.windll.kernel32
                snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                if snap != wintypes.HANDLE(-1).value:
                    ppid_map_nt: Dict[int, List[int]] = defaultdict(list)
                    try:
                        pe = PROCESSENTRY32()
                        pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
                        if k32.Process32First(snap, ctypes.byref(pe)):
                            while True:
                                ppid_map_nt[int(pe.th32ParentProcessID)].append(int(pe.th32ProcessID))
                                if not k32.Process32Next(snap, ctypes.byref(pe)):
                                    break
                    finally:
                        k32.CloseHandle(snap)

                    q_nt: Deque[int] = deque([root_pid])
                    while q_nt:
                        curr = q_nt.popleft()
                        for ch in ppid_map_nt.get(curr, []):
                            if ch not in visited and ch not in self._protected_pids and ch > 1:
                                visited.add(ch)
                                descendants.append(ch)
                                q_nt.append(ch)
            except Exception:
                pass

        return descendants

    def _candidate_cgroup_dirs(self, sandbox_id: Optional[str]) -> List[Path]:
        clean_id = SelfCleanId(sandbox_id)
        if not clean_id or clean_id == "unknown":
            return []
        return [
            self.cgroup_roots[0] / f"sbx_{clean_id}",
            self.cgroup_roots[-1] / f"sandbox_{clean_id}",
        ]

    # ==========================================================================
    # BƯỚC PHÒNG THỦ TỨC THÌ: HỦY TIẾN TRÌNH CHA + TOÀN BỘ CÂY TIẾN TRÌNH CON
    # ==========================================================================
    def terminate_sandbox(
        self,
        pid: Optional[int] = None,
        sandbox_id: Optional[str] = None,
        reason: str = "Security Policy Violation",
    ) -> Dict[str, Any]:
        """
        Thực thi lệnh hủy khẩn cấp phiên Sandbox vi phạm cùng toàn bộ các tiến trình con bên dưới.
        Trả về biên bản xử lý gồm trạng thái killed, danh sách descendant_pids_killed và reaction_time_ms.
        """
        start_ns = time.perf_counter_ns()
        methods_used: List[str] = []
        killed = False
        errors: List[str] = []
        descendant_pids: List[int] = []

        # Chốt an toàn: Không bao giờ gửi SIGKILL vào PID bảo vệ (PID 1 hoặc chính Gateway/Collector)
        if pid is not None and pid in self._protected_pids:
            receipt = {
                "killed": False,
                "dry_run": self.dry_run,
                "sandbox_id": sandbox_id,
                "pid": pid,
                "descendant_pids_killed": [],
                "methods": ["PROTECTED_PID_GUARD"],
                "reason": reason,
                "error": f"Từ chối hủy PID được bảo vệ ({pid})",
                "reaction_time_ms": 0.0,
            }
            with self._lock:
                self._kill_history.append(receipt)
            return receipt

        if pid is not None and pid > 1:
            descendant_pids = self.discover_descendant_pids(pid)

        if self.dry_run:
            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
            receipt = {
                "killed": True,
                "dry_run": True,
                "sandbox_id": sandbox_id,
                "pid": pid,
                "descendant_pids_killed": descendant_pids,
                "methods": ["DRY_RUN_SIGKILL_TREE"],
                "reason": reason,
                "reaction_time_ms": elapsed_ms,
            }
            with self._lock:
                self._kill_history.append(receipt)
            return receipt

        # Bước 1: Hủy nguyên tử toàn bộ Cgroup v2 của Sandbox (Hợp đồng 2)
        for cg_dir in self._candidate_cgroup_dirs(sandbox_id):
            kill_file = cg_dir / "cgroup.kill"
            try:
                if kill_file.exists():
                    kill_file.write_text("1")
                    methods_used.append(f"cgroup.kill({cg_dir})")
                    killed = True
            except OSError as exc:
                errors.append(f"cgroup.kill: {exc}")

        # Bước 2: Đóng băng (SIGSTOP) & Tiêu diệt đệ quy toàn bộ cây tiến trình con + tiến trình gốc
        if pid is not None and pid > 1:
            sig_kill = getattr(signal, "SIGKILL", signal.SIGTERM)
            sig_stop = getattr(signal, "SIGSTOP", None)

            # Trên Windows: dùng taskkill /F /T để diệt cả cây tiến trình con nếu không có SIGKILL POSIX
            if os.name == "nt":
                try:
                    tk = subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        capture_output=True,
                        text=True,
                        timeout=3,
                    )
                    if tk.returncode == 0:
                        methods_used.append(f"taskkill_tree(pid={pid})")
                        killed = True
                except Exception:
                    pass

            # 2a. Gửi SIGSTOP đóng băng gốc và các tiến trình con để chặn đứng fork-race
            if sig_stop is not None:
                for target_p in [pid] + descendant_pids:
                    try:
                        os.kill(target_p, sig_stop)
                    except OSError:
                        pass

            # 2b. Gửi SIGKILL từ dưới lên (các tiến trình cháu/con trước) kể cả những con đã tách setsid()
            killed_children: List[int] = []
            for child_pid in reversed(descendant_pids):
                try:
                    os.kill(child_pid, sig_kill)
                    killed_children.append(child_pid)
                    killed = True
                except ProcessLookupError:
                    killed_children.append(child_pid)
                    killed = True
                except OSError as exc:
                    errors.append(f"kill_child({child_pid}): {exc}")

            if killed_children:
                methods_used.append(f"kill_descendants(count={len(killed_children)})")

            # 2c. Hủy toàn bộ Process Group của tiến trình gốc
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                try:
                    pgid = os.getpgid(pid)
                    if pgid > 1 and pgid not in self._protected_pids:
                        os.killpg(pgid, sig_kill)
                        methods_used.append(f"killpg(pgid={pgid},SIGKILL)")
                        killed = True
                except ProcessLookupError:
                    methods_used.append("process_already_exited")
                    killed = True
                except PermissionError as exc:
                    errors.append(f"killpg: {exc}")
                except OSError:
                    pass

            # 2d. Gửi SIGKILL trực tiếp tới PID gốc
            try:
                os.kill(pid, sig_kill)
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
            "descendant_pids_killed": descendant_pids,
            "methods": methods_used,
            "errors": errors,
            "reason": reason,
            "reaction_time_ms": elapsed_ms,
        }
        with self._lock:
            self._kill_history.append(receipt)
        return receipt

    # ==========================================================================
    # QUY TRÌNH RESET SANDBOX ĐA TIẾN TRÌNH CON (5 SUB-PROCESSES PIPELINE)
    # ==========================================================================
    def reset_sandbox(
        self,
        sandbox_id: str,
        pid: Optional[int] = None,
        workspace_path: Optional[str] = None,
        detector: Optional[ThreatDetector] = None,
        reason: str = "Automated Post-Incident Sandbox Reset",
        already_killed_receipt: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Thực hiện quy trình Khôi phục & Reset Sandbox sạch hoàn toàn qua 5 tiến trình con tuần tự:
          1. kill_process_tree      : Tiêu diệt tiến trình gốc & toàn bộ cây tiến trình con/cháu còn sót.
          2. teardown_network_ns    : Gỡ bỏ Network Namespace, cặp veth và bản ghi mạng của phiên.
          3. reclaim_cgroup         : Thu hồi thư mục Cgroup v2 (`sbx_<id>`).
          4. wipe_workspace_files   : Xóa sạch thư mục tạm `/tmp/agent_sbx_<id>` và mã độc rơi rớt.
          5. reset_telemetry_state  : Xóa trạng thái cửa sổ trượt ThreatDetector, sẵn sàng phiên mới.
        """
        start_ns = time.perf_counter_ns()
        clean_id = SelfCleanId(sandbox_id) or "unknown"
        sub_processes: List[Dict[str, Any]] = []

        # --- Tiến trình con 1: Hủy toàn bộ cây tiến trình cha & con ---
        if already_killed_receipt is not None:
            kill_res = already_killed_receipt
        else:
            kill_res = self.terminate_sandbox(pid=pid, sandbox_id=sandbox_id, reason=reason)

        sub_processes.append({
            "step": 1,
            "name": "kill_process_tree",
            "status": "DONE" if (kill_res.get("killed") or pid is None) else "SKIPPED",
            "descendant_pids_killed": kill_res.get("descendant_pids_killed", []),
            "methods": kill_res.get("methods", []),
        })

        # --- Tiến trình con 2: Cô lập & Thu hồi Network Namespace + Veth Pair ---
        net_status = "SKIPPED"
        net_detail = "Offline mode hoặc không chạy dưới quyền Linux root"
        if not self.dry_run and clean_id != "unknown":
            if self.net_controller.is_linux_root():
                meta = self.net_controller.compute_sandbox_network(clean_id)
                if Path(meta["netns_path"]).exists():
                    td = self.net_controller.teardown_namespace(clean_id)
                    net_status = "DONE" if td.get("success") else "FAILED"
                    net_detail = f"Đã gỡ bỏ {meta['netns_name']} và veth {meta['veth_host']}"
                else:
                    net_status = "DONE"
                    net_detail = f"Không có netns hoạt động ({meta['netns_name']})"
            # Dọn bản ghi trong /tmp/agent_sandbox_netns_registry.json nếu có
            reg_file = Path("/tmp/agent_sandbox_netns_registry.json")
            if reg_file.exists():
                try:
                    reg_data = json.loads(reg_file.read_text(encoding="utf-8"))
                    if clean_id in reg_data or sandbox_id in reg_data:
                        reg_data.pop(clean_id, None)
                        reg_data.pop(sandbox_id, None)
                        reg_file.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
                except Exception:
                    pass
        elif self.dry_run:
            net_status = "DRY_RUN"
            net_detail = "Mô phỏng thu hồi Network Namespace"

        sub_processes.append({
            "step": 2,
            "name": "teardown_network_ns",
            "status": net_status,
            "detail": net_detail,
        })

        # --- Tiến trình con 3: Giải phóng thư mục Cgroup v2 ---
        removed_cgroups: List[str] = []
        if not self.dry_run:
            for cg_dir in self._candidate_cgroup_dirs(sandbox_id):
                if cg_dir.exists():
                    kill_file = cg_dir / "cgroup.kill"
                    try:
                        if kill_file.exists():
                            kill_file.write_text("1")
                    except OSError:
                        pass
                    for _ in range(3):
                        try:
                            cg_dir.rmdir()
                            removed_cgroups.append(str(cg_dir))
                            break
                        except OSError:
                            # Nếu là thư mục giả lập trong unit test chứa file cgroup.kill thì dọn sạch
                            if cg_dir.parent not in (Path("/sys/fs/cgroup/agent_sandbox"), Path("/sys/fs/cgroup")):
                                shutil.rmtree(cg_dir, ignore_errors=True)
                                removed_cgroups.append(str(cg_dir))
                                break
                            time.sleep(0.02)

        sub_processes.append({
            "step": 3,
            "name": "reclaim_cgroup",
            "status": "DRY_RUN" if self.dry_run else "DONE",
            "reclaimed_paths": removed_cgroups,
        })

        # --- Tiến trình con 4: Xóa sạch Ephemeral Workspace & Tệp tạm độc hại ---
        wiped_workspaces: List[str] = []
        candidate_ws: List[Path] = []
        if clean_id != "unknown":
            for root in self.workspace_roots:
                candidate_ws.append(root / f"agent_sbx_{clean_id}")
        if workspace_path:
            ws_p = Path(workspace_path).resolve()
            # Chốt an toàn: chỉ xóa thư mục nằm bên trong workspace_roots hoặc /tmp
            allowed_bases = [r.resolve() for r in self.workspace_roots] + [Path(tempfile.gettempdir()).resolve()]
            if any(str(ws_p).startswith(str(base)) and ws_p != base for base in allowed_bases):
                candidate_ws.append(ws_p)

        if not self.dry_run:
            seen_ws: Set[str] = set()
            for ws_target in candidate_ws:
                key = str(ws_target)
                if key in seen_ws:
                    continue
                seen_ws.add(key)
                if ws_target.exists():
                    shutil.rmtree(ws_target, ignore_errors=True)
                    if not ws_target.exists():
                        wiped_workspaces.append(key)

        sub_processes.append({
            "step": 4,
            "name": "wipe_workspace_files",
            "status": "DRY_RUN" if self.dry_run else "DONE",
            "wiped_paths": wiped_workspaces,
        })

        # --- Tiến trình con 5: Reset trạng thái giám sát Telemetry & Sẵn sàng phiên sạch ---
        state_cleared = False
        if detector is not None:
            state_cleared = detector.reset_sandbox_state(sandbox_id)

        sub_processes.append({
            "step": 5,
            "name": "reset_telemetry_state",
            "status": "DONE",
            "detector_window_cleared": state_cleared,
            "ready_for_reinit": True,
        })

        total_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        reset_receipt = {
            "reset_completed": True,
            "dry_run": self.dry_run,
            "sandbox_id": sandbox_id,
            "pid": pid,
            "reason": reason,
            "sub_processes": sub_processes,
            "total_reset_time_ms": total_ms,
        }
        with self._lock:
            self._reset_history.append(reset_receipt)
        return reset_receipt

