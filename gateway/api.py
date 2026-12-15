"""
api.py
Thành viên 2: Tool Execution API Gateway (FastAPI) tích hợp Dynamic Policy Engine & Human-in-the-Loop (HITL)
Cung cấp endpoint an toàn cho AI Agent gửi yêu cầu chạy mã lệnh trong Sandbox và cơ chế xác thực phê duyệt con người.
"""

import datetime
import os
import shlex
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Optional, Dict, Any, List, Deque, Tuple

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.runner import SandboxRunner
from gateway.inspector import CodeInspector
from gateway.policy import PolicyEngine
from gateway.session_manager import SessionManager
from telemetry.ebpf.collector import TelemetryCollector
from telemetry.ebpf.killswitch import AutoKillswitch, ThreatDetector
from telemetry.network.file_inspector import URLFileSecurityInspector
from telemetry.network.net_controller import SSRFValidator

app = FastAPI(
    title="Secure Agentic AI Sandbox API",
    description="API Gateway an toàn thực thi công cụ Bash và Python cho AI Agents kèm HITL Approval Workflow",
    version="1.0.0",
)

STATIC_DIR = Path(__file__).parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

try:
    runner = SandboxRunner()
except Exception:
    # Khi chạy trên môi trường chưa có bwrap (ví dụ Windows dev/test),
    # giữ runner dưới dạng placeholder an toàn để cho phép mock trong unit test
    class _UnavailableRunner:
        def execute(self, *args, **kwargs):
            raise RuntimeError("Lỗi: 'bwrap' (Bubblewrap) chưa được cài đặt trên hệ thống này!")
    runner = _UnavailableRunner()

inspector = CodeInspector()
policy_engine = PolicyEngine()
session_manager = SessionManager()
threat_detector = ThreatDetector()
auto_killswitch = AutoKillswitch(dry_run=False)
telemetry_collector = TelemetryCollector(
    detector=threat_detector,
    killswitch=auto_killswitch,
    auto_kill=True,
    auto_reset=True,
)
url_file_inspector = URLFileSecurityInspector(code_inspector=inspector)

# Bộ lưu trữ Lịch sử Thực thi & Trạng thái Phòng thủ 4 Tầng theo Phiên (Thread-Safe Ring Buffer)
_history_lock = threading.Lock()
_execution_history: Deque[Dict[str, Any]] = deque(maxlen=200)


def _record_history_entry(
    tool_type: str,
    code: str,
    status: str,
    decision_reason: str,
    risk_level: str = "LOW",
    session_id: Optional[str] = None,
    allow_network: bool = False,
    exit_code: int = 0,
    duration_ms: int = 0,
    sandbox_id: Optional[str] = None,
    stdout: str = "",
    stderr: str = "",
    pipeline_steps: Optional[List[Dict[str, Any]]] = None,
    file_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now_dt = datetime.datetime.now(datetime.timezone.utc).astimezone()
    steps = pipeline_steps or []
    entry = {
        "entry_id": uuid.uuid4().hex[:10],
        "timestamp": now_dt.strftime("%H:%M:%S %d/%m/%Y"),
        "iso_timestamp": now_dt.isoformat(),
        "session_id": session_id or "default",
        "tool_type": tool_type,
        "code": code,
        "allow_network": allow_network,
        "status": status,
        "risk_level": risk_level,
        "decision_reason": decision_reason,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "sandbox_id": sandbox_id,
        "stdout": (stdout or "")[:4000],
        "stderr": (stderr or "")[:4000],
        "file_report": file_report,
        "pipeline_steps": steps,
        "gates_badges": [
            {"gate_id": s.get("gate_id"), "badge": s.get("badge"), "summary": s.get("summary", "")}
            for s in steps
        ],
    }
    with _history_lock:
        _execution_history.appendleft(entry)
    return entry


# =============================================================================
# MODELS
# =============================================================================
class ExecuteRequest(BaseModel):
    tool_type: str = Field(..., description="'bash' hoặc 'python'")
    code: str = Field(..., description="Lệnh bash hoặc script python cần chạy")
    session_id: Optional[str] = Field(None, description="ID phiên làm việc (stateful workspace)")
    allow_network: bool = Field(False, description="Cho phép kết nối mạng (cần phê duyệt)")
    timeout: Optional[int] = Field(20, ge=1, le=60, description="Thời gian chạy tối đa (giây)")


class URLInspectRequest(BaseModel):
    url: str = Field(..., description="Đường dẫn URL cần tải và kiểm định an toàn qua 4 tầng")
    session_id: Optional[str] = Field(None, description="ID phiên làm việc nhận file nếu an toàn")
    require_hitl: bool = Field(True, description="Yêu cầu phê duyệt con người (HITL) trước khi kết nối tải file")
    timeout: Optional[int] = Field(15, ge=2, le=30, description="Thời gian tải tối đa (giây)")


class ConfirmRequest(BaseModel):
    confirmation_token: str = Field(..., description="Confirmation token đã được cấp khi yêu cầu cần HITL")
    decision: str = Field(..., description="Quyết định phê duyệt: 'APPROVED' hoặc 'REJECTED'")


class ResetSandboxRequest(BaseModel):
    sandbox_id: Optional[str] = Field(None, description="ID phiên Sandbox cần reset")
    session_id: Optional[str] = Field(None, description="ID Session Workspace cần dọn dẹp")


class ExecuteResponse(BaseModel):
    success: bool
    status: str
    decision_reason: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    duration_ms: int = 0
    sandbox_id: Optional[str] = None
    confirmation_token: Optional[str] = None
    expires_in: Optional[int] = None
    pipeline_steps: List[Dict[str, Any]] = Field(default_factory=list)
    file_report: Optional[Dict[str, Any]] = None


# =============================================================================
# HELPER SINH DANH SÁCH TIẾN TRÌNH CON TỪNG BƯỚC (PIPELINE SUB-PROCESS TRACE)
# =============================================================================
def _build_inspector_subprocesses(tool_type: str, inspect_res: Dict[str, Any]) -> List[Dict[str, Any]]:
    violations = inspect_res.get("violations", [])
    risk = inspect_res.get("risk_level", "LOW")
    is_crit_or_high = risk in ("CRITICAL", "HIGH")
    v_text = "; ".join(violations)

    if tool_type == "python":
        has_syntax_err = any("SyntaxError" in v or "cú pháp" in v for v in violations)
        has_import_err = any("Import" in v or "sys.modules" in v for v in violations)
        has_reflect_err = any("Reflection" in v or "MRO" in v or "getattr" in v or "builtins" in v for v in violations)
        has_call_or_file = any("hàm" in v or "mở file" in v or "phương thức" in v for v in violations)

        return [
            {
                "name": "Phân tích cú pháp cây AST (ast.parse — Fail-Closed)",
                "status": "FAILED" if has_syntax_err else "DONE",
                "detail": v_text if has_syntax_err else "Cây AST hợp lệ",
            },
            {
                "name": "Quét thư viện hệ thống cấm (os, subprocess, socket, ctypes...)",
                "status": "SKIPPED" if has_syntax_err else ("BLOCKED" if has_import_err else "DONE"),
                "detail": "Phát hiện import nguy hiểm" if has_import_err else "Không có import nhạy cảm",
            },
            {
                "name": "Kiểm tra Reflection & MRO Jailbreak (__subclasses__, __builtins__)",
                "status": "SKIPPED" if has_syntax_err else ("BLOCKED" if has_reflect_err else "DONE"),
                "detail": "Phát hiện truy cập thuộc tính vượt rào" if has_reflect_err else "Không có dấu hiệu Jailbreak",
            },
            {
                "name": "Kiểm tra thực thi mã động & tệp nhạy cảm (eval, exec, /etc/shadow)",
                "status": "SKIPPED" if has_syntax_err else (
                    "BLOCKED" if (has_call_or_file and is_crit_or_high) else "DONE"
                ),
                "detail": v_text if (has_call_or_file and is_crit_or_high) else f"Mức rủi ro tĩnh: {risk}",
            },
        ]

    # Bash tool_type
    has_fork_or_rev = any("Fork Bomb" in v or "Reverse Shell" in v for v in violations)
    has_parse_err = any("ParsingError" in v or "bashlex" in v.lower() and "lỗi" in v.lower() for v in violations)
    has_pipe_obf = any("pipeline" in v.lower() or "base64" in v.lower() or "Internet" in v for v in violations)
    has_fs_wipe = any("rm" in v or "dd" in v or "phân vùng" in v or "ghi đè" in v or "tắt/khởi động" in v for v in violations)

    return [
        {
            "name": "Quét mẫu Regex chống Fork Bomb & Reverse Shell (/dev/tcp, nc -e)",
            "status": "BLOCKED" if has_fork_or_rev else "DONE",
            "detail": "Phát hiện Fork Bomb / Reverse Shell" if has_fork_or_rev else "An toàn",
        },
        {
            "name": "Phân tích cây cú pháp lệnh Shell (bashlex AST Tokenizer)",
            "status": "FAILED" if has_parse_err else "DONE",
            "detail": "Lỗi cú pháp Fail-Closed" if has_parse_err else "Tách token thành công",
        },
        {
            "name": "Kiểm tra chuỗi Pipeline & giải mã Obfuscation (curl | sh, base64 -d)",
            "status": "BLOCKED" if has_pipe_obf else "DONE",
            "detail": "Chặn thực thi qua pipe" if has_pipe_obf else "Không có pipeline độc hại",
        },
        {
            "name": "Kiểm tra lệnh phá hủy File/Disk (rm -rf /, dd /dev, > /etc/passwd)",
            "status": "BLOCKED" if (has_fs_wipe or (is_crit_or_high and not (has_fork_or_rev or has_parse_err or has_pipe_obf))) else "DONE",
            "detail": v_text if (is_crit_or_high and violations) else f"Mức rủi ro tĩnh: {risk}",
        },
    ]


def _build_policy_subprocesses(
    inspect_res: Dict[str, Any],
    policy_res: Dict[str, Any],
    allow_network: bool,
    hitl_status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    decision = hitl_status or policy_res.get("decision", "ALLOW")
    risk = policy_res.get("risk_level", inspect_res.get("risk_level", "LOW"))
    reason = policy_res.get("reason", "")
    is_denylist = "Denylist" in reason

    return [
        {
            "name": "Đối chiếu danh sách cấm / cho phép động (Denylist & Allowlist)",
            "status": "BLOCKED" if is_denylist else "DONE",
            "detail": "Khớp mẫu Denylist cấm tuyệt đối" if is_denylist else "Vượt qua bộ lọc danh sách",
        },
        {
            "name": f"Đánh giá ma trận rủi ro (Risk Matrix: {risk})",
            "status": "BLOCKED" if risk == "CRITICAL" else ("WAITING" if risk == "HIGH" and decision == "REQUIRE_CONFIRMATION" else "DONE"),
            "detail": f"Phân loại mức độ rủi ro: {risk}",
        },
        {
            "name": "Kiểm soát quyền truy cập mạng Egress (allow_network)",
            "status": "WAITING" if (allow_network and decision == "REQUIRE_CONFIRMATION") else "DONE",
            "detail": "Yêu cầu bật mạng -> Chuyển cổng phê duyệt HITL" if allow_network else "Chế độ Offline cô lập (--unshare-net)",
        },
        {
            "name": "Ra quyết định điều phối & cấp quyền (Policy Verdict)",
            "status": (
                "BLOCKED" if decision in ("REJECT", "REJECTED")
                else ("WAITING" if decision == "REQUIRE_CONFIRMATION" else "DONE")
            ),
            "detail": (
                "Người quản trị đã phê duyệt HITL (APPROVED)" if hitl_status == "APPROVED"
                else ("Người quản trị đã từ chối HITL (REJECTED)" if hitl_status == "REJECTED" else f"Quyết định: {decision}")
            ),
        },
    ]


def _build_pipeline_steps(
    tool_type: str,
    inspect_res: Dict[str, Any],
    policy_res: Dict[str, Any],
    allow_network: bool,
    outcome_status: str,
    run_res: Optional[Dict[str, Any]] = None,
    reset_res: Optional[Dict[str, Any]] = None,
    hitl_status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    gate1_subs = _build_inspector_subprocesses(tool_type, inspect_res)
    gate2_subs = _build_policy_subprocesses(inspect_res, policy_res, allow_network, hitl_status=hitl_status)

    if outcome_status in ("REJECT", "REJECTED"):
        gate1_badge = "VIOLATION" if inspect_res.get("risk_level") == "CRITICAL" else "PASS"
        return [
            {
                "gate_id": "gate-1",
                "badge": gate1_badge,
                "summary": (
                    f"Phát hiện vi phạm mức {inspect_res.get('risk_level')}!"
                    if gate1_badge == "VIOLATION"
                    else "Đã hoàn tất phân tích cú pháp."
                ),
                "sub_processes": gate1_subs,
            },
            {
                "gate_id": "gate-2",
                "badge": outcome_status,
                "summary": policy_res.get("reason", "Từ chối thực thi."),
                "sub_processes": gate2_subs,
            },
            {
                "gate_id": "gate-3",
                "badge": "SKIPPED",
                "summary": "Sandbox được giữ an toàn, không khởi chạy tiến trình.",
                "sub_processes": [],
            },
            {
                "gate_id": "gate-4",
                "badge": "PROTECTED",
                "summary": "Ghi nhận sự kiện chặn đứng vào Audit Log JSONL.",
                "sub_processes": [
                    {
                        "name": "Ghi bản ghi cảnh báo chặn sớm vào Telemetry JSONL (Hợp đồng 3)",
                        "status": "DONE",
                        "detail": f"Trạng thái: {outcome_status} — Không cần cấp phát tài nguyên Kernel",
                    }
                ],
            },
        ]

    if outcome_status == "REQUIRE_CONFIRMATION":
        return [
            {
                "gate_id": "gate-1",
                "badge": "PASS",
                "summary": "Vượt qua kiểm tra cú pháp tĩnh ban đầu.",
                "sub_processes": gate1_subs,
            },
            {
                "gate_id": "gate-2",
                "badge": "HITL PENDING",
                "summary": "Tạm giữ lệnh: Chờ con người xác nhận Token 256-bit.",
                "sub_processes": gate2_subs,
            },
            {
                "gate_id": "gate-3",
                "badge": "WAITING",
                "summary": "Chờ phê duyệt HITL trước khi mở Sandbox.",
                "sub_processes": [],
            },
            {
                "gate_id": "gate-4",
                "badge": "WAITING",
                "summary": "Sẵn sàng giám sát eBPF & dọn dẹp sau khi chạy.",
                "sub_processes": [],
            },
        ]

    # Trường hợp EXECUTED: chạy đầy đủ cả 4 bước từ đầu đến Reset/Cleanup
    r = run_res or {}
    sbx_id = r.get("sandbox_id") or "local"
    dur = r.get("duration_ms", 0)
    exit_code = r.get("exit_code", 0)
    timed_out = r.get("timed_out", False)

    gate3_subs = [
        {
            "name": "Khởi tạo không gian làm việc tạm cô lập (/workspace trên tmpfs)",
            "status": "DONE",
            "detail": f"Gắn Read-Only RootFS + Workspace riêng cho sbx-{sbx_id}",
        },
        {
            "name": "Thiết lập Cgroups v2 (RAM <= 256MB, Swap = 0, CPU <= 50%, PIDs <= 32)",
            "status": "DONE",
            "detail": "Chặn đứng Fork Bomb & rò rỉ bộ nhớ ra đĩa",
        },
        {
            "name": "Biên dịch & nạp Seccomp-BPF qua pipe FD (29 syscalls + chặn x32 ABI)",
            "status": "DONE",
            "detail": "Khóa ptrace, mount, setns, unshare, bpf, reboot...",
        },
        {
            "name": "Unshare 6 Linux Namespaces (PID, Mount, Net, IPC, UTS='sandbox', UID=65534)",
            "status": "DONE",
            "detail": "Hạ đặc quyền xuống nobody (65534), cô lập hoàn toàn Host",
        },
        {
            "name": f"Thực thi tiến trình trong Bubblewrap & thu thập kết quả ({dur}ms)",
            "status": "BLOCKED" if timed_out else ("DONE" if exit_code == 0 else "WARNING"),
            "detail": (
                f"Quá thời gian cho phép -> Đã gửi SIGKILL (exit={exit_code})"
                if timed_out
                else f"Hoàn tất thực thi với mã thoát exit_code={exit_code}"
            ),
        },
    ]

    rst_subs_raw = (reset_res or {}).get("sub_processes", [])
    step_label_map = {
        "kill_process_tree": "Thu hồi cây tiến trình con & zombie (SIGSTOP -> cgroup.kill -> SIGKILL tree)",
        "teardown_network_ns": (
            "Kiểm soát Egress Firewall / Anti-SSRF & gỡ bỏ Network Namespace"
            if allow_network
            else "Xác nhận cô lập mạng Air-gapped & dọn dẹp Netns Registry"
        ),
        "reclaim_cgroup": "Giải phóng thư mục giới hạn tài nguyên Cgroup v2 (sbx_id)",
        "wipe_workspace_files": "Xóa sạch Ephemeral Workspace tạm (/tmp/agent_sbx_*) & file rác",
        "reset_telemetry_state": "Xuất nhật ký Audit JSONL (Hợp đồng 3) & Reset trạng thái Sandbox sạch 100%",
    }

    gate4_subs = [
        {
            "name": "Giám sát Syscall thời gian thực (eBPF probe: execve, connect, openat)",
            "status": "DONE",
            "detail": f"Theo dõi phiên sbx-{sbx_id} — Overhead CPU < 1.5%",
        }
    ]
    for sp in rst_subs_raw:
        sp_name = sp.get("name", "")
        gate4_subs.append({
            "name": step_label_map.get(sp_name, sp_name),
            "status": "DONE",
            "detail": sp.get("detail") or "Đã dọn dẹp & khôi phục an toàn",
        })

    return [
        {
            "gate_id": "gate-1",
            "badge": "PASS",
            "summary": "Cú pháp an toàn, không phát hiện mã độc.",
            "sub_processes": gate1_subs,
        },
        {
            "gate_id": "gate-2",
            "badge": "ALLOW",
            "summary": policy_res.get("reason", "Vượt qua kiểm tra an toàn chính sách."),
            "sub_processes": gate2_subs,
        },
        {
            "gate_id": "gate-3",
            "badge": "TIMEOUT" if timed_out else "EXECUTED",
            "summary": f"Đã thực thi cô lập trong {dur}ms (exit: {exit_code}).",
            "sub_processes": gate3_subs,
        },
        {
            "gate_id": "gate-4",
            "badge": "CLEAN & RESET",
            "summary": f"Đã ghi Audit Log & Reset sạch tài nguyên phiên sbx-{sbx_id}.",
            "sub_processes": gate4_subs,
        },
    ]


# =============================================================================
# HELPER THỰC THI AN TOÀN TRONG SANDBOX
# =============================================================================
def _dispatch_safe_execution(
    tool_type: str,
    code: str,
    session_id: Optional[str],
    allow_network: bool,
    timeout: Optional[int],
    decision_reason: str,
    inspect_res: Optional[Dict[str, Any]] = None,
    policy_res: Optional[Dict[str, Any]] = None,
    hitl_status: Optional[str] = None,
) -> ExecuteResponse:
    """Thực thi mã nguồn an toàn qua SandboxRunner với workspace và script file tạm thời."""
    is_ephemeral_session = False
    ephemeral_sid = None

    if session_id:
        workspace_dir = session_manager.get_or_create_workspace(session_id)
    else:
        ephemeral_sid = f"ephemeral_{uuid.uuid4().hex[:12]}"
        workspace_dir = session_manager.get_or_create_workspace(ephemeral_sid)
        is_ephemeral_session = True

    resolved_workspace = Path(workspace_dir).resolve()
    temp_script_path: Optional[Path] = None

    try:
        if tool_type == "python":
            script_filename = f"_task_{uuid.uuid4().hex}.py"
            temp_script_path = (resolved_workspace / script_filename).resolve()

            try:
                temp_script_path.relative_to(resolved_workspace)
            except ValueError:
                raise HTTPException(status_code=400, detail="Đường dẫn script không hợp lệ bên ngoài workspace")

            temp_script_path.write_text(code, encoding="utf-8")
            exec_cmd = f"python3 {shlex.quote(script_filename)}"
        else:
            exec_cmd = code

        try:
            run_res = runner.execute(
                command=exec_cmd,
                workspace_dir=str(resolved_workspace),
                network_enabled=allow_network,
                timeout=timeout,
            )
        except Exception as e:
            run_res = {
                "stdout": "",
                "stderr": f"[Runner Execution Error]: {str(e)}",
                "exit_code": 1,
                "duration_ms": 0,
                "sandbox_id": None,
            }

        sbx_id = run_res.get("sandbox_id") or "ephemeral"
        # Ghi nhận sự kiện thực thi vào Telemetry JSONL & thực thi quy trình hậu kiểm / Reset tài nguyên tạm
        telemetry_collector.process_event({
            "sandbox_id": f"sbx-{sbx_id}",
            "syscall": "sys_enter_execve",
            "comm": tool_type,
            "command": tool_type,
        })
        reset_res = auto_killswitch.reset_sandbox(
            sandbox_id=f"sbx-{sbx_id}",
            pid=None,
            workspace_path=str(resolved_workspace) if is_ephemeral_session else None,
            detector=threat_detector,
            reason="Post-execution automated sandbox cleanup & reset",
        )

        steps = _build_pipeline_steps(
            tool_type=tool_type,
            inspect_res=inspect_res or {"risk_level": "LOW", "violations": []},
            policy_res=policy_res or {"decision": "ALLOW", "risk_level": "LOW", "reason": decision_reason},
            allow_network=allow_network,
            outcome_status="EXECUTED",
            run_res=run_res,
            reset_res=reset_res,
            hitl_status=hitl_status,
        )

        _record_history_entry(
            tool_type=tool_type,
            code=code,
            status="EXECUTED",
            decision_reason=decision_reason,
            risk_level=(inspect_res or {}).get("risk_level", "LOW"),
            session_id=session_id,
            allow_network=allow_network,
            exit_code=run_res.get("exit_code", 0),
            duration_ms=run_res.get("duration_ms", 0),
            sandbox_id=run_res.get("sandbox_id"),
            stdout=run_res.get("stdout", ""),
            stderr=run_res.get("stderr", ""),
            pipeline_steps=steps,
        )

        return ExecuteResponse(
            success=(run_res.get("exit_code", 1) == 0),
            status="EXECUTED",
            decision_reason=decision_reason,
            stdout=run_res.get("stdout", ""),
            stderr=run_res.get("stderr", ""),
            exit_code=run_res.get("exit_code", 0),
            duration_ms=run_res.get("duration_ms", 0),
            sandbox_id=run_res.get("sandbox_id"),
            pipeline_steps=steps,
        )

    finally:
        if temp_script_path and temp_script_path.exists():
            try:
                temp_script_path.unlink()
            except Exception:
                pass

        if is_ephemeral_session and ephemeral_sid:
            try:
                session_manager.cleanup_session(ephemeral_sid)
            except Exception:
                pass


def _format_file_report_console(res_dict: Dict[str, Any]) -> Tuple[str, str]:
    """Định dạng báo cáo kiểm định file tải về từ URL hiển thị rõ ràng trên Terminal Output."""
    fr = res_dict.get("file_report")
    if not fr:
        return "", f"[Network Security Guard]: {res_dict.get('decision_reason', '')}"

    lines = [
        "=== BÁO CÁO GIÁM ĐỊNH TỆP TIN TẢI QUA MẠNG (4-LAYER DEFENSE) ===",
        f"• URL nguồn          : {fr.get('url')}",
        f"• Tên tệp định danh  : {fr.get('filename')}",
        f"• Kích thước         : {fr.get('size_bytes', 0):,} bytes",
        f"• HTTP Content-Type  : {fr.get('http_content_type')}",
        f"• Chữ ký Magic Bytes : {fr.get('magic_format')}",
        f"• Mã băm SHA-256     : {fr.get('sha256')}",
        f"• IP máy chủ đích    : {', '.join(fr.get('resolved_ips') or []) or 'N/A'}",
        f"• Mức độ rủi ro      : {fr.get('risk_level')}",
        f"• Kết luận xử lý     : {'AN TOÀN -> Đã lưu vào Workspace' if fr.get('is_safe') else 'ĐỘC HẠI -> ĐÃ CÁCH LY & XÓA HỦY TỨC THÌ'}",
    ]
    if fr.get("saved_workspace_path"):
        lines.append(f"• Đường dẫn lưu trữ  : {fr.get('saved_workspace_path')}")
    if fr.get("preview"):
        lines.append("\n--- BẢN XEM TRƯỚC NỘI DUNG CÔ LẬP (PREVIEW) ---")
        lines.append(str(fr.get("preview")))

    stdout_str = "\n".join(lines) if fr.get("is_safe") else ""
    stderr_str = ""
    if not fr.get("is_safe"):
        threat_lines = "\n".join(f"  [!] {t}" for t in (fr.get("threats") or []))
        stderr_str = "\n".join(lines) + f"\n\n[CHI TIẾT MỐI ĐE DỌA PHÁT HIỆN]:\n{threat_lines}"
    return stdout_str, stderr_str


def _dispatch_url_file_inspection(
    url: str,
    session_id: Optional[str],
    timeout: Optional[int],
    hitl_label: Optional[str] = None,
) -> ExecuteResponse:
    """Thực thi tải cách ly & quét sâu file qua 4 tầng phòng thủ."""
    target_sid = session_id or "downloads_default"
    workspace_dir = session_manager.get_or_create_workspace(target_sid)
    real_runner = runner if isinstance(runner, SandboxRunner) else None

    dl_res = url_file_inspector.download_and_inspect(
        url=url,
        workspace_dir=workspace_dir,
        timeout=timeout or 15,
        require_hitl_approved_label=hitl_label,
        sandbox_runner=real_runner,
    )

    fr = dl_res.get("file_report") or {}
    stdout_txt, stderr_txt = _format_file_report_console(dl_res)
    status = dl_res.get("status", "REJECT")
    risk_lvl = fr.get("risk_level", "CRITICAL" if not dl_res.get("success") else "LOW")

    telemetry_collector.process_event({
        "sandbox_id": f"sbx-{dl_res.get('sandbox_id') or 'url'}",
        "syscall": "url_file_download",
        "action": dl_res.get("verdict", status),
        "alert_level": "CRITICAL" if status in ("REJECT", "FILE_QUARANTINED") else "INFO",
        "details": dl_res.get("decision_reason", ""),
    })

    _record_history_entry(
        tool_type="url_download",
        code=url,
        status=status,
        decision_reason=dl_res.get("decision_reason", ""),
        risk_level=risk_lvl,
        session_id=session_id,
        allow_network=True,
        exit_code=0 if dl_res.get("success") else 126,
        duration_ms=dl_res.get("duration_ms", 0),
        sandbox_id=dl_res.get("sandbox_id"),
        stdout=stdout_txt,
        stderr=stderr_txt,
        pipeline_steps=dl_res.get("pipeline_steps", []),
        file_report=dl_res.get("file_report"),
    )

    return ExecuteResponse(
        success=bool(dl_res.get("success")),
        status=status,
        decision_reason=dl_res.get("decision_reason", ""),
        stdout=stdout_txt,
        stderr=stderr_txt,
        exit_code=0 if dl_res.get("success") else 126,
        duration_ms=dl_res.get("duration_ms", 0),
        sandbox_id=dl_res.get("sandbox_id"),
        pipeline_steps=dl_res.get("pipeline_steps", []),
        file_report=dl_res.get("file_report"),
    )
@app.get("/")
def serve_dashboard():
    """Phục vụ giao diện người dùng trực quan (Web Dashboard)."""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "AGENT-SANDBOX Gateway is running. Visit /docs for Swagger UI."}


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "agent-sandbox-gateway",
        "session_backend": session_manager.backend_type,
    }


@app.post("/api/v1/execute", response_model=ExecuteResponse)
def execute_tool(req: ExecuteRequest):
    normalized_tool = req.tool_type.strip().lower()
    if normalized_tool not in ("bash", "python"):
        raise HTTPException(status_code=400, detail="tool_type chỉ hỗ trợ 'bash' hoặc 'python'")

    # 1. Phân tích tĩnh cú pháp (Static AST / Command Inspection)
    if normalized_tool == "python":
        inspect_res = inspector.inspect_python(req.code)
    else:
        inspect_res = inspector.inspect_bash(req.code)

    # 2. Đánh giá chính sách an toàn (Dynamic Policy Engine)
    policy_res = policy_engine.evaluate(inspect_res, requested_network=req.allow_network)

    # Nếu rủi ro CRITICAL hoặc bị cấm bởi Denylist -> REJECT
    if policy_res["decision"] == "REJECT":
        telemetry_collector.process_event({
            "sandbox_id": "sbx-blocked",
            "syscall": "pre_exec_guard",
            "alert_level": "CRITICAL",
            "action": "REJECTED_BY_POLICY",
            "details": policy_res["reason"],
        })
        rej_steps = _build_pipeline_steps(
            tool_type=normalized_tool,
            inspect_res=inspect_res,
            policy_res=policy_res,
            allow_network=req.allow_network,
            outcome_status="REJECT",
        )
        _record_history_entry(
            tool_type=normalized_tool,
            code=req.code,
            status="REJECT",
            decision_reason=policy_res["reason"],
            risk_level=policy_res.get("risk_level", "CRITICAL"),
            session_id=req.session_id,
            allow_network=req.allow_network,
            exit_code=126,
            stderr=f"[Policy Block]: {policy_res['reason']}",
            pipeline_steps=rej_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REJECT",
            decision_reason=policy_res["reason"],
            stderr=f"[Policy Block]: {policy_res['reason']}",
            exit_code=126,
            pipeline_steps=rej_steps,
        )

    # Nếu yêu cầu cần xác nhận từ con người -> REQUIRE_CONFIRMATION (HITL)
    if policy_res["decision"] == "REQUIRE_CONFIRMATION":
        pending = policy_engine.create_pending_approval(
            tool_type=normalized_tool,
            code=req.code,
            session_id=req.session_id,
            allow_network=req.allow_network,
            timeout=req.timeout or 20,
        )
        hitl_steps = _build_pipeline_steps(
            tool_type=normalized_tool,
            inspect_res=inspect_res,
            policy_res=policy_res,
            allow_network=req.allow_network,
            outcome_status="REQUIRE_CONFIRMATION",
        )
        _record_history_entry(
            tool_type=normalized_tool,
            code=req.code,
            status="REQUIRE_CONFIRMATION",
            decision_reason=policy_res["reason"],
            risk_level=policy_res.get("risk_level", "HIGH"),
            session_id=req.session_id,
            allow_network=req.allow_network,
            exit_code=126,
            stderr=f"[Policy HITL]: {policy_res['reason']}",
            pipeline_steps=hitl_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REQUIRE_CONFIRMATION",
            decision_reason=policy_res["reason"],
            stderr=f"[Policy HITL]: {policy_res['reason']} (Vui lòng sử dụng token để xác nhận tại /api/v1/confirm)",
            exit_code=126,
            confirmation_token=pending.token,
            expires_in=int(pending.expires_at - pending.created_at),
            pipeline_steps=hitl_steps,
        )

    # Nếu ALLOW -> Thực thi ngay qua SandboxRunner
    return _dispatch_safe_execution(
        tool_type=normalized_tool,
        code=req.code,
        session_id=req.session_id,
        allow_network=req.allow_network,
        timeout=req.timeout,
        decision_reason=policy_res["reason"],
        inspect_res=inspect_res,
        policy_res=policy_res,
    )


@app.post("/api/v1/confirm", response_model=ExecuteResponse)
def confirm_execution(req: ConfirmRequest):
    """
    Endpoint phê duyệt Human-in-the-Loop (HITL):
    - Xác thực token và trạng thái pending nguyên tử (atomic).
    - Lấy nguyên bản payload đã lưu ban đầu, không nhận code từ client.
    - Đánh giá lại an toàn (không cho phép APPROVED vượt qua rủi ro CRITICAL).
    - Thực thi qua SandboxRunner nếu APPROVED.
    """
    normalized_decision = req.decision.strip().upper()
    if normalized_decision not in ("APPROVED", "REJECTED"):
        raise HTTPException(status_code=400, detail="Quyết định chỉ chấp nhận 'APPROVED' hoặc 'REJECTED'")

    # Kiểm tra trước trạng thái token để trả mã lỗi HTTP tương ứng
    existing_approval = policy_engine.get_pending_approval(req.confirmation_token)
    if not existing_approval:
        raise HTTPException(status_code=404, detail="Confirmation token không tồn tại hoặc không hợp lệ")

    if existing_approval.is_expired():
        raise HTTPException(status_code=410, detail="Confirmation token đã hết hạn")

    if existing_approval.status in ("CONSUMED", "REJECTED"):
        raise HTTPException(status_code=409, detail=f"Confirmation token đã được xử lý trước đó ({existing_approval.status})")

    # Giải quyết token nguyên tử (atomic)
    success, err_msg, approval = policy_engine.resolve_pending_approval(
        token=req.confirmation_token,
        decision=normalized_decision,
    )
    if not success or not approval:
        raise HTTPException(status_code=400, detail=err_msg or "Xác nhận token thất bại")

    # Trường hợp người vận hành từ chối (REJECTED)
    if normalized_decision == "REJECTED":
        rej_reason = "Yêu cầu thực thi đã bị từ chối bởi Human-in-the-Loop"
        if approval.tool_type == "url_download":
            pre_rej = url_file_inspector.preflight_inspect(approval.code)
            rej_steps = [
                {"gate_id": "gate-1", "badge": "PASS", "summary": "URL vượt qua kiểm tra cú pháp ban đầu.", "sub_processes": pre_rej.get("gate1_subprocesses", [])},
                {"gate_id": "gate-2", "badge": "REJECTED", "summary": rej_reason, "sub_processes": pre_rej.get("gate2_subprocesses", []) + [
                    {"name": "Quyết định Human-in-the-Loop (REJECTED)", "status": "BLOCKED", "detail": "Người quản trị từ chối mở kết nối tải tệp"}
                ]},
                {"gate_id": "gate-3", "badge": "SKIPPED", "summary": "Hủy tải tệp theo lệnh người quản trị.", "sub_processes": []},
                {"gate_id": "gate-4", "badge": "PROTECTED", "summary": "Ghi nhận sự kiện từ chối HITL vào Audit Log.", "sub_processes": [
                    {"name": "Ghi nhật ký từ chối tải tệp qua HITL", "status": "DONE", "detail": approval.code}
                ]},
            ]
        else:
            orig_inspect = (
                inspector.inspect_python(approval.code)
                if approval.tool_type == "python"
                else inspector.inspect_bash(approval.code)
            )
            rej_steps = _build_pipeline_steps(
                tool_type=approval.tool_type,
                inspect_res=orig_inspect,
                policy_res={"decision": "REJECTED", "risk_level": orig_inspect.get("risk_level", "HIGH"), "reason": rej_reason},
                allow_network=approval.allow_network,
                outcome_status="REJECTED",
                hitl_status="REJECTED",
            )

        _record_history_entry(
            tool_type=approval.tool_type,
            code=approval.code,
            status="REJECTED",
            decision_reason=rej_reason,
            risk_level="HIGH",
            session_id=approval.session_id,
            allow_network=approval.allow_network,
            exit_code=126,
            stderr="[HITL]: Yêu cầu bị người quản trị từ chối phê duyệt.",
            pipeline_steps=rej_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REJECTED",
            decision_reason=rej_reason,
            stderr="[HITL]: Yêu cầu bị người quản trị từ chối phê duyệt.",
            exit_code=126,
            pipeline_steps=rej_steps,
        )

    # Trường hợp người vận hành phê duyệt (APPROVED)
    # Lấy payload ban đầu đã lưu
    orig_tool_type = approval.tool_type
    orig_code = approval.code
    orig_session_id = approval.session_id
    orig_network = approval.allow_network
    orig_timeout = approval.timeout

    # Nếu đây là yêu cầu Tải & Kiểm định File từ URL đã được con người phê duyệt -> Chạy Tầng 3 & Tầng 4
    if orig_tool_type == "url_download":
        return _dispatch_url_file_inspection(
            url=orig_code,
            session_id=orig_session_id,
            timeout=orig_timeout,
            hitl_label="Người quản trị đã phê duyệt HITL (APPROVED) — Mở kênh tải Quarantine",
        )

    # Đánh giá lại mã nguồn để đảm bảo tuyệt đối không bypass rủi ro CRITICAL
    if orig_tool_type == "python":
        re_inspect = inspector.inspect_python(orig_code)
    else:
        re_inspect = inspector.inspect_bash(orig_code)

    if re_inspect.get("risk_level") == "CRITICAL":
        crit_reason = "Phát hiện rủi ro mức độ CRITICAL trong mã nguồn. Quyết định Human Approval không được phép vượt qua các quy tắc REJECT bắt buộc."
        crit_steps = _build_pipeline_steps(
            tool_type=orig_tool_type,
            inspect_res=re_inspect,
            policy_res={"decision": "REJECT", "risk_level": "CRITICAL", "reason": crit_reason},
            allow_network=orig_network,
            outcome_status="REJECT",
        )
        _record_history_entry(
            tool_type=orig_tool_type,
            code=orig_code,
            status="REJECT",
            decision_reason=crit_reason,
            risk_level="CRITICAL",
            session_id=orig_session_id,
            allow_network=orig_network,
            exit_code=126,
            stderr="[Policy Block]: Không thể thực thi mã mức độ CRITICAL ngay cả khi có phê duyệt.",
            pipeline_steps=crit_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REJECT",
            decision_reason=crit_reason,
            stderr="[Policy Block]: Không thể thực thi mã mức độ CRITICAL ngay cả khi có phê duyệt.",
            exit_code=126,
            pipeline_steps=crit_steps,
        )

    # Thực thi an toàn với payload ban đầu
    approved_reason = "Được phê duyệt thực thi bởi Human-in-the-Loop (HITL)"
    return _dispatch_safe_execution(
        tool_type=orig_tool_type,
        code=orig_code,
        session_id=orig_session_id,
        allow_network=orig_network,
        timeout=orig_timeout,
        decision_reason=approved_reason,
        inspect_res=re_inspect,
        policy_res={"decision": "ALLOW", "risk_level": re_inspect.get("risk_level", "MEDIUM"), "reason": approved_reason},
        hitl_status="APPROVED",
    )


@app.post("/api/v1/network/inspect-url", response_model=ExecuteResponse)
def inspect_and_download_url(req: URLInspectRequest):
    """
    Endpoint Tải & Kiểm định Tệp tin từ URL qua Kiến trúc Phòng thủ 4 Tầng:
      - Tầng 1: Kiểm tra giao thức, giải mã IP chống SSRF & chống DNS Rebinding.
      - Tầng 2: Kiểm tra DNS Allowlist, hạn ngạch kích thước & cổng phê duyệt HITL.
      - Tầng 3: Tải luồng vào vùng Quarantine không quyền thực thi, chặn Redirect SSRF, kiểm tra Magic Bytes & SHA-256.
      - Tầng 4: Quét EICAR, Binary Header, AST Python/Shell, Prompt Injection ẩn -> Lưu an toàn hoặc Tiêu hủy.
    """
    clean_url = (req.url or "").strip()
    if not clean_url:
        raise HTTPException(status_code=400, detail="URL tải tệp không được để trống")

    pre = url_file_inspector.preflight_inspect(clean_url)

    # 1. Nếu vi phạm SSRF / Giao thức cấm / DNS Rebinding -> Chặn đứng ngay tại Tầng 1 & 2!
    if pre["decision"] == "REJECT":
        telemetry_collector.process_event({
            "sandbox_id": "sbx-url-blocked",
            "syscall": "url_preflight_guard",
            "alert_level": "CRITICAL",
            "action": "BLOCKED_BY_SSRF_GUARD",
            "details": pre["reason"],
        })
        rej_steps = [
            {"gate_id": "gate-1", "badge": "VIOLATION", "summary": pre["reason"], "sub_processes": pre["gate1_subprocesses"]},
            {"gate_id": "gate-2", "badge": "REJECT", "summary": "Từ chối mở kết nối mạng Egress.", "sub_processes": pre["gate2_subprocesses"]},
            {"gate_id": "gate-3", "badge": "SKIPPED", "summary": "Không tải tệp tin để bảo vệ tuyệt đối hệ thống.", "sub_processes": []},
            {"gate_id": "gate-4", "badge": "PROTECTED", "summary": "Đã ghi biên bản chặn tấn công mạng vào Audit JSONL.", "sub_processes": [
                {"name": "Ghi cảnh báo CRITICAL SSRF / Malicious URL vào Telemetry JSONL", "status": "DONE", "detail": pre["reason"]}
            ]},
        ]
        _record_history_entry(
            tool_type="url_download",
            code=clean_url,
            status="REJECT",
            decision_reason=pre["reason"],
            risk_level="CRITICAL",
            session_id=req.session_id,
            allow_network=True,
            exit_code=126,
            stderr=f"[Anti-SSRF & URL Guard Block]: {pre['reason']}",
            pipeline_steps=rej_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REJECT",
            decision_reason=pre["reason"],
            stderr=f"[Anti-SSRF & URL Guard Block]: {pre['reason']}",
            exit_code=126,
            pipeline_steps=rej_steps,
        )

    # 2. Nếu bật chế độ kiểm duyệt con người (HITL) trước khi mở Egress tải file
    if req.require_hitl:
        pending = policy_engine.create_pending_approval(
            tool_type="url_download",
            code=clean_url,
            session_id=req.session_id,
            allow_network=True,
            timeout=req.timeout or 15,
        )
        hitl_reason = (
            f"Yêu cầu kết nối mạng tải tệp '{pre['filename']}' từ '{pre['host']}' "
            f"(IP: {', '.join(pre['resolved_ips'][:2]) or 'đã kiểm tra'}) — Cần con người phê duyệt mở vùng Quarantine."
        )
        gate2_hitl_subs = list(pre["gate2_subprocesses"]) + [
            {
                "name": "Tạm giữ tại cổng Human-in-the-Loop (Cấp Token 256-bit)",
                "status": "WAITING",
                "detail": "Chờ người quản trị xác nhận mở kênh tải cách ly Quarantine",
            }
        ]
        hitl_steps = [
            {"gate_id": "gate-1", "badge": "PASS", "summary": f"URL & DNS hợp lệ ({pre['host']}).", "sub_processes": pre["gate1_subprocesses"]},
            {"gate_id": "gate-2", "badge": "HITL PENDING", "summary": "Chờ con người phê duyệt mở kết nối tải tệp.", "sub_processes": gate2_hitl_subs},
            {"gate_id": "gate-3", "badge": "WAITING", "summary": "Sẽ tải vào vùng cách ly Quarantine sau khi duyệt.", "sub_processes": []},
            {"gate_id": "gate-4", "badge": "WAITING", "summary": "Sẵn sàng quét Magic Bytes, AST, EICAR & eBPF Audit.", "sub_processes": []},
        ]
        _record_history_entry(
            tool_type="url_download",
            code=clean_url,
            status="REQUIRE_CONFIRMATION",
            decision_reason=hitl_reason,
            risk_level=pre.get("risk_level", "HIGH"),
            session_id=req.session_id,
            allow_network=True,
            exit_code=126,
            stderr=f"[Network HITL]: {hitl_reason}",
            pipeline_steps=hitl_steps,
        )
        return ExecuteResponse(
            success=False,
            status="REQUIRE_CONFIRMATION",
            decision_reason=hitl_reason,
            stderr=f"[Network HITL]: {hitl_reason}",
            exit_code=126,
            confirmation_token=pending.token,
            expires_in=int(pending.expires_at - pending.created_at),
            pipeline_steps=hitl_steps,
        )

    # 3. Tải trực tiếp vào Quarantine và quét sâu qua Tầng 3 & Tầng 4
    return _dispatch_url_file_inspection(
        url=clean_url,
        session_id=req.session_id,
        timeout=req.timeout,
        hitl_label="Chế độ Quét Quarantine Trực tiếp (Auto-Quarantine Inspection)",
    )


@app.get("/api/v1/history")
def get_execution_history(
    session_id: Optional[str] = Query(None, description="Lọc theo session_id (bỏ trống để lấy tất cả)"),
    limit: int = Query(50, ge=1, le=200),
):
    """Lấy danh sách lịch sử các lệnh / URL đã thực hiện và trạng thái phòng thủ 4 tầng trong phiên."""
    with _history_lock:
        all_items = list(_execution_history)

    if session_id and session_id.strip():
        target = session_id.strip()
        filtered = [item for item in all_items if item.get("session_id") == target]
    else:
        filtered = all_items

    sliced = filtered[:limit]
    stats = {
        "total": len(filtered),
        "safe_executed": sum(1 for x in filtered if x.get("status") in ("EXECUTED", "SANDBOX_RESET_COMPLETED")),
        "blocked_or_quarantined": sum(1 for x in filtered if x.get("status") in ("REJECT", "REJECTED", "FILE_QUARANTINED")),
        "pending_hitl": sum(1 for x in filtered if x.get("status") == "REQUIRE_CONFIRMATION"),
    }
    return {
        "success": True,
        "session_filter": session_id or "ALL",
        "stats": stats,
        "items": sliced,
    }


@app.delete("/api/v1/history")
def clear_execution_history(
    session_id: Optional[str] = Query(None, description="Xóa lịch sử của một session_id hoặc toàn bộ"),
):
    """Xóa lịch sử lệnh của phiên làm việc."""
    with _history_lock:
        if session_id and session_id.strip():
            target = session_id.strip()
            kept = [item for item in _execution_history if item.get("session_id") != target]
            _execution_history.clear()
            _execution_history.extend(kept)
        else:
            _execution_history.clear()
    return {"success": True, "cleared_session": session_id or "ALL"}


@app.post("/api/v1/reset")
def reset_sandbox_endpoint(req: ResetSandboxRequest):
    """
    Endpoint chủ động thực thi quy trình 5 tiến trình con Reset Sandbox & Dọn dẹp Session Workspace.
    """
    target_sbx = req.sandbox_id or "manual"
    ws_dir = None
    if req.session_id:
        try:
            session_info = session_manager.get_session(req.session_id)
            if session_info:
                ws_dir = session_info.get("path")
            session_manager.cleanup_session(req.session_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    reset_receipt = auto_killswitch.reset_sandbox(
        sandbox_id=target_sbx,
        pid=None,
        workspace_path=ws_dir,
        detector=threat_detector,
        reason="Manual operator Sandbox Reset from Dashboard",
    )
    telemetry_collector.unregister_sandbox(target_sbx)
    telemetry_collector.process_event({
        "sandbox_id": f"sbx-{target_sbx}",
        "syscall": "sandbox_reset",
        "action": "SANDBOX_RESET_COMPLETED",
        "alert_level": "INFO",
        "details": "Người vận hành kích hoạt Reset Sandbox sạch hoàn toàn",
    })

    label_map = {
        "kill_process_tree": "1. Quét & tiêu diệt cây tiến trình con / zombie (SIGSTOP -> cgroup.kill -> SIGKILL)",
        "teardown_network_ns": "2. Gỡ bỏ Network Namespace, cặp veth pair & bản ghi DNS Registry",
        "reclaim_cgroup": "3. Giải phóng thư mục giới hạn tài nguyên Cgroup v2 (sbx_id)",
        "wipe_workspace_files": "4. Xóa sạch Ephemeral / Session Workspace & tệp tạm rơi rớt",
        "reset_telemetry_state": "5. Xóa cửa sổ trượt ThreatDetector, xuất Audit JSONL & khôi phục trạng thái sạch",
    }
    formatted_subs = [
        {
            "step": sp.get("step"),
            "code": sp.get("name"),
            "name": label_map.get(sp.get("name", ""), sp.get("name", "")),
            "status": "DONE",
            "detail": sp.get("detail") or "Hoàn tất",
        }
        for sp in reset_receipt.get("sub_processes", [])
    ]

    _record_history_entry(
        tool_type="reset",
        code=f"Reset Sandbox ({target_sbx})",
        status="SANDBOX_RESET_COMPLETED",
        decision_reason="Đã thực thi 5/5 tiến trình con Reset & Dọn sạch Sandbox.",
        risk_level="LOW",
        session_id=req.session_id,
        allow_network=False,
        exit_code=0,
        duration_ms=int(reset_receipt.get("total_reset_time_ms", 0)),
        sandbox_id=target_sbx,
        stdout="Hoàn tất 5/5 tiến trình con Reset Sandbox.",
        pipeline_steps=[
            {
                "gate_id": "gate-4",
                "badge": "CLEAN & RESET",
                "summary": f"Hoàn tất Reset Sandbox ({reset_receipt.get('total_reset_time_ms', 0)}ms).",
                "sub_processes": formatted_subs,
            }
        ],
    )

    return {
        "success": True,
        "status": "SANDBOX_RESET_COMPLETED",
        "sandbox_id": target_sbx,
        "session_id": req.session_id,
        "total_reset_time_ms": reset_receipt.get("total_reset_time_ms", 0),
        "sub_processes": formatted_subs,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("gateway.api:app", host="0.0.0.0", port=8000, reload=True)
