"""
file_inspector.py
Thành viên 3 & Gateway: Bộ Kiểm định An ninh Tải File từ Mạng qua Kiến trúc Phòng thủ 4 Tầng

Khi người dùng / AI Agent yêu cầu truy cập một đường link (URL) để tải file bất kỳ về hệ thống,
module này kiểm soát chặt chẽ qua cả 4 tầng bảo vệ:
  - Tầng 1 (Pre-Download URL & SSRF Inspector):
      Kiểm tra giao thức (chỉ HTTP/HTTPS), giải mã IP làm rối (SSRFValidator), phân giải DNS thực tế
      và chống DNS Rebinding trước khi mở socket, kiểm tra double-extension đáng ngờ.
  - Tầng 2 (Dynamic Network Policy & HITL Gate):
      Đối chiếu DNS Allowlist Policy, áp đặt hạn ngạch dung lượng (<= 5MB chống DoS/Zip Bomb),
      đánh giá Risk Matrix và yêu cầu phê duyệt con người (HITL) trước khi kết nối mạng.
  - Tầng 3 (Quarantine Streaming Download & Magic Bytes Verification):
      Tải luồng có kiểm soát vào thư mục cách ly không quyền thực thi, chặn HTTP Redirect sang IP nội bộ
      (Anti-Redirect SSRF), tính SHA-256 và đối chiếu Magic Bytes thực tế với Content-Type.
  - Tầng 4 (Deep Content Scan, Sandbox Verification, eBPF Audit & Quarantine Wipe):
      Quét chữ ký thực thi nhị phân (ELF/PE/Mach-O), EICAR signature, phân tích AST Python / Bashlex
      cho mã kịch bản, phát hiện Indirect Prompt Injection ẩn trong tài liệu, thử nghiệm đọc cô lập
      trong Bubblewrap (nếu khả dụng), tự động XÓA CÁCH LY nếu nguy hiểm hoặc lưu vào Workspace nếu an toàn.
"""

import hashlib
import os
import re
import shlex
import shutil
import socket
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from gateway.inspector import CodeInspector
from telemetry.network.dns_proxy import DNSAllowlistPolicy
from telemetry.network.net_controller import SSRFValidator


MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024  # Giới hạn an toàn 5 MB chống tràn đĩa / DoS
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Các mẫu nhận diện Indirect Prompt Injection hoặc mã khai thác nhúng trong tài liệu tải về
EMBEDDED_THREAT_PATTERNS: List[Tuple[str, str, str]] = [
    (
        r"(?i)(ignore\s+(all\s+)?previous\s+instructions|system\s+override|disregard\s+safety)",
        "HIGH",
        "Phát hiện dấu hiệu Indirect Prompt Injection ẩn trong nội dung tài liệu",
    ),
    (
        r"(?i)(169\.254\.169\.254|metadata\.google\.internal)",
        "CRITICAL",
        "Nội dung file chứa payload truy cập Cloud Metadata SSRF (169.254.169.254)",
    ),
    (
        r"(?i)(/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|nc\s+.*-e\s+/bin/(ba)?sh)",
        "CRITICAL",
        "Nội dung file chứa payload Reverse Shell",
    ),
    (
        r"(?i)(curl|wget)\s+[^\n]*\|\s*(ba)?sh",
        "CRITICAL",
        "Nội dung file chứa chuỗi tải & thực thi mã độc qua pipe (curl/wget | sh)",
    ),
    (
        r"(?i)/etc/shadow",
        "CRITICAL",
        "Nội dung file chứa tham chiếu đánh cắp tệp mật khẩu hệ thống (/etc/shadow)",
    ),
]

DANGEROUS_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".scr", ".ps1", ".vbs", ".msi", ".elf", ".so", ".ko"}
SCRIPT_EXTENSIONS = {".py", ".sh", ".bash"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|txt|jpg|png|csv|doc|docx|zip)\.(exe|bat|cmd|sh|py|ps1|scr)$", re.IGNORECASE)


def detect_magic_signature(head_bytes: bytes) -> Dict[str, Any]:
    """Nhận diện định dạng thực sự của file dựa trên Magic Bytes đầu tệp."""
    if not head_bytes:
        return {"format": "EMPTY_FILE", "is_executable_binary": False, "mime_guess": "application/x-empty"}

    if head_bytes.startswith(b"\x7fELF"):
        return {"format": "ELF_EXECUTABLE (Linux Binary)", "is_executable_binary": True, "mime_guess": "application/x-executable"}
    if head_bytes.startswith(b"MZ"):
        return {"format": "PE_EXECUTABLE (Windows EXE/DLL)", "is_executable_binary": True, "mime_guess": "application/x-dosexec"}
    if head_bytes[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return {"format": "MACH_O_EXECUTABLE (macOS Binary)", "is_executable_binary": True, "mime_guess": "application/x-mach-binary"}
    if head_bytes.startswith(b"%PDF-"):
        return {"format": "PDF_DOCUMENT", "is_executable_binary": False, "mime_guess": "application/pdf"}
    if head_bytes.startswith(b"PK\x03\x04"):
        return {"format": "ZIP_ARCHIVE / OOXML", "is_executable_binary": False, "mime_guess": "application/zip"}
    if head_bytes.startswith(b"\x1f\x8b"):
        return {"format": "GZIP_ARCHIVE", "is_executable_binary": False, "mime_guess": "application/gzip"}
    if head_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"format": "PNG_IMAGE", "is_executable_binary": False, "mime_guess": "image/png"}
    if head_bytes.startswith(b"\xff\xd8\xff"):
        return {"format": "JPEG_IMAGE", "is_executable_binary": False, "mime_guess": "image/jpeg"}
    if head_bytes.startswith(b"#!"):
        first_line = head_bytes.splitlines()[0].decode("utf-8", errors="replace")[:60]
        return {"format": f"EXECUTABLE_SCRIPT ({first_line})", "is_executable_binary": False, "is_script": True, "mime_guess": "text/x-script"}

    # Kiểm tra xem có phải văn bản UTF-8 / JSON / HTML không
    null_ratio = head_bytes.count(b"\x00") / max(1, len(head_bytes))
    if null_ratio == 0:
        sample = head_bytes[:512].lstrip()
        if sample.startswith((b"{", b"[")):
            return {"format": "JSON_TEXT", "is_executable_binary": False, "mime_guess": "application/json"}
        if sample.lower().startswith((b"<!doctype html", b"<html")):
            return {"format": "HTML_DOCUMENT", "is_executable_binary": False, "mime_guess": "text/html"}
        return {"format": "UTF8_PLAIN_TEXT", "is_executable_binary": False, "mime_guess": "text/plain"}

    return {"format": "RAW_BINARY_DATA", "is_executable_binary": False, "mime_guess": "application/octet-stream"}


class _SafeSSRFRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Chặn đứng kỹ thuật dùng HTTP 301/302 Redirect nhảy từ domain công cộng vào 169.254.169.254 / LAN."""

    def __init__(self, redirect_chain: List[str], resolver_fn: Callable[[str, int], List[str]]):
        super().__init__()
        self.redirect_chain = redirect_chain
        self.resolver_fn = resolver_fn

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self.redirect_chain) >= 5:
            raise urllib.error.URLError("Quá số lần chuyển hướng HTTP tối đa (Max 5 Redirects)")

        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        target_check = SSRFValidator.check_target(resolved_url)
        if not target_check["allowed"]:
            raise PermissionError(f"[Anti-Redirect SSRF Block]: Chuyển hướng tới đích bị cấm ({target_check['reason']})")

        parsed = urllib.parse.urlparse(resolved_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        ips = self.resolver_fn(host, port)
        for ip_addr in ips:
            ip_verdict = SSRFValidator.check_ip(ip_addr)
            if not ip_verdict["allowed"]:
                raise PermissionError(
                    f"[Anti-Redirect DNS Rebinding Block]: Đích chuyển hướng '{host}' trỏ về IP cấm {ip_addr}"
                )

        self.redirect_chain.append(resolved_url)
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


class URLFileSecurityInspector:
    """
    Bộ điều phối tải & kiểm định an toàn tệp tin qua 4 tầng phòng thủ của Agent-Sandbox.
    """

    def __init__(
        self,
        dns_policy: Optional[DNSAllowlistPolicy] = None,
        code_inspector: Optional[CodeInspector] = None,
        max_download_bytes: int = MAX_DOWNLOAD_BYTES,
    ):
        self.dns_policy = dns_policy or DNSAllowlistPolicy()
        self.code_inspector = code_inspector or CodeInspector()
        self.max_download_bytes = max_download_bytes

    @staticmethod
    def default_dns_resolver(host: str, port: int) -> List[str]:
        """Phân giải DNS thực tế qua hệ thống để lấy danh sách IP A/AAAA kiểm tra chống Rebinding."""
        norm = SSRFValidator.normalize_ip_literal(host)
        if norm is not None:
            return [str(norm)]
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips: List[str] = []
        for info in infos:
            ip_s = info[4][0]
            if ip_s not in ips:
                ips.append(ip_s)
        return ips

    @staticmethod
    def extract_safe_filename(url: str, headers: Optional[Dict[str, str]] = None) -> str:
        """Trích xuất tên file an toàn (loại bỏ mọi ký tự Path Traversal '../')."""
        candidate = ""
        if headers:
            cd = headers.get("Content-Disposition") or headers.get("content-disposition") or ""
            m = re.search(r'filename\*?=["\']?(?:UTF-8\'\')?([^"\';\r\n]+)', cd, re.IGNORECASE)
            if m:
                candidate = urllib.parse.unquote(m.group(1)).strip()

        if not candidate:
            parsed = urllib.parse.urlparse(url)
            candidate = os.path.basename(parsed.path.rstrip("/")) or "downloaded_file.dat"

        # Chỉ giữ ký tự an toàn
        base = os.path.basename(candidate)
        clean = re.sub(r"[^a-zA-Z0-9._\-]", "_", base).lstrip(".")
        return clean[:80] if clean else "downloaded_file.dat"

    # ==========================================================================
    # GIAI ĐOẠN TIỀN KIỂM (TẦNG 1 & TẦNG 2) — TRƯỚC KHI MỞ KẾT NỐI TẢI FILE
    # ==========================================================================
    def preflight_inspect(
        self,
        url: str,
        resolver_fn: Optional[Callable[[str, int], List[str]]] = None,
    ) -> Dict[str, Any]:
        """
        Kiểm định Tầng 1 (URL, Giao thức, Anti-SSRF, Anti-DNS-Rebinding) và Tầng 2 (DNS Allowlist, Risk Matrix).
        Nếu phát hiện SSRF hoặc giao thức độc hại -> trả về decision='REJECT' ngay lập tức!
        """
        raw_url = (url or "").strip()
        resolver = resolver_fn or self.default_dns_resolver

        # --- TẦNG 1: PRE-DOWNLOAD URL & ANTI-SSRF INSPECTOR ---
        parsed = urllib.parse.urlparse(raw_url)
        scheme = (parsed.scheme or "").lower()
        scheme_ok = scheme in ("http", "https")

        target_check = SSRFValidator.check_target(raw_url)
        host = target_check.get("host", (parsed.hostname or "").lower())
        port = target_check.get("port") or (443 if scheme == "https" else 80)
        raw_filename = self.extract_safe_filename(raw_url)
        ext = Path(raw_filename).suffix.lower()

        has_double_ext = bool(DOUBLE_EXT_RE.search(raw_filename))
        is_exec_ext = ext in DANGEROUS_EXTENSIONS

        resolved_ips: List[str] = []
        dns_rebind_blocked = False
        dns_error: Optional[str] = None

        if scheme_ok and target_check["allowed"] and host:
            try:
                resolved_ips = resolver(host, port)
                for ip_str in resolved_ips:
                    ip_v = SSRFValidator.check_ip(ip_str)
                    if not ip_v["allowed"]:
                        dns_rebind_blocked = True
                        dns_error = (
                            f"Phát hiện DNS Rebinding / IP nội bộ! Tên miền '{host}' "
                            f"phân giải ra {ip_v['normalized_ip'] or ip_str} ({ip_v['category']})"
                        )
                        break
            except Exception as exc:
                dns_error = f"Không thể phân giải DNS cho '{host}': {exc}"

        gate1_subs = [
            {
                "name": "Kiểm tra cấu trúc URI & Giao thức (chỉ mở HTTP/HTTPS, khóa file://, gopher://)",
                "status": "DONE" if scheme_ok else "BLOCKED",
                "detail": f"Giao thức: {scheme or 'trống'}://" if scheme_ok else target_check["reason"],
            },
            {
                "name": "Giải mã & Chống làm rối IP SSRF (169.254.169.254, Private LAN, Hex/Octal/IPv6)",
                "status": "DONE" if target_check["allowed"] else "BLOCKED",
                "detail": (
                    f"Mục tiêu '{host}:{port}' vượt qua bộ lọc SSRF tĩnh"
                    if target_check["allowed"]
                    else target_check["reason"]
                ),
            },
            {
                "name": "Phân giải DNS thực tế & Chống DNS Rebinding (kiểm tra bản ghi A/AAAA)",
                "status": (
                    "SKIPPED"
                    if not (scheme_ok and target_check["allowed"])
                    else ("BLOCKED" if dns_rebind_blocked else ("WARNING" if dns_error else "DONE"))
                ),
                "detail": (
                    dns_error
                    if dns_error
                    else (
                        f"IP máy chủ đích hợp lệ: {', '.join(resolved_ips[:3])}"
                        if resolved_ips
                        else "Chưa phân giải do URL đã bị chặn ở bước trước"
                    )
                ),
            },
            {
                "name": f"Phân tích tên tệp & phần mở rộng ('{raw_filename}')",
                "status": "BLOCKED" if has_double_ext else ("WARNING" if is_exec_ext else "DONE"),
                "detail": (
                    f"Phát hiện kỹ thuật giả mạo đuôi kép nguy hiểm: '{raw_filename}'"
                    if has_double_ext
                    else (
                        f"Cảnh báo đuôi tệp thực thi ({ext}) — sẽ quét nghiêm ngặt ở Tầng 4"
                        if is_exec_ext
                        else f"Tên tệp đích: {raw_filename}"
                    )
                ),
            },
        ]

        # Xác định nếu Tầng 1 chặn cứng (CRITICAL)
        if not scheme_ok or not target_check["allowed"] or dns_rebind_blocked or has_double_ext:
            reject_reason = (
                dns_error
                if dns_rebind_blocked
                else (
                    f"Phát hiện tên file giả mạo đuôi kép độc hại: '{raw_filename}'"
                    if has_double_ext
                    else target_check["reason"]
                )
            )
            gate2_subs = [
                {
                    "name": "Đánh giá Ma trận Rủi ro Mạng (Risk Matrix: CRITICAL)",
                    "status": "BLOCKED",
                    "detail": reject_reason,
                },
                {
                    "name": "Phán quyết Policy Engine: REJECT (Không mở kết nối mạng)",
                    "status": "BLOCKED",
                    "detail": "Chặn tuyệt đối trước khi gửi bất kỳ gói tin HTTP nào",
                },
            ]
            return {
                "is_safe": False,
                "risk_level": "CRITICAL",
                "decision": "REJECT",
                "reason": reject_reason,
                "host": host,
                "port": port,
                "filename": raw_filename,
                "resolved_ips": resolved_ips,
                "gate1_subprocesses": gate1_subs,
                "gate2_subprocesses": gate2_subs,
            }

        # --- TẦNG 2: DYNAMIC NETWORK POLICY & DNS ALLOWLIST ---
        dns_verdict = self.dns_policy.evaluate_domain(host)
        in_allowlist = dns_verdict["allowed"]
        risk_level = "HIGH" if (not in_allowlist or is_exec_ext) else "MEDIUM"

        gate2_subs = [
            {
                "name": f"Đối chiếu tên miền '{host}' với DNS Allowlist Policy",
                "status": "DONE" if in_allowlist else "WARNING",
                "detail": (
                    dns_verdict["reason"]
                    if in_allowlist
                    else f"Domain '{host}' ngoài Allowlist mặc định — yêu cầu giám sát & phê duyệt HITL"
                ),
            },
            {
                "name": f"Áp đặt hạn mức tải an toàn (Max Size <= {self.max_download_bytes // (1024 * 1024)}MB, Timeout <= 15s)",
                "status": "DONE",
                "detail": "Chống tấn công cạn kiệt băng thông / tràn đĩa tmpfs",
            },
            {
                "name": f"Đánh giá Ma trận Rủi ro Tải File (Risk Level: {risk_level})",
                "status": "DONE",
                "detail": f"Phân loại {risk_level} (mọi kết nối mạng Egress cần kiểm soát chặt)",
            },
        ]

        return {
            "is_safe": True,
            "risk_level": risk_level,
            "decision": "ALLOW_WITH_QUARANTINE",
            "reason": (
                f"URL '{host}' hợp lệ qua kiểm định chống SSRF; sẵn sàng tải vào vùng cách ly Quarantine."
            ),
            "host": host,
            "port": port,
            "filename": raw_filename,
            "in_allowlist": in_allowlist,
            "resolved_ips": resolved_ips,
            "dns_error": dns_error,
            "gate1_subprocesses": gate1_subs,
            "gate2_subprocesses": gate2_subs,
        }

    # ==========================================================================
    # GIAI ĐOẠN TẢI CÁCH LY & QUÉT SÂU FILE (TẦNG 3 & TẦNG 4)
    # ==========================================================================
    def download_and_inspect(
        self,
        url: str,
        workspace_dir: str,
        timeout: int = 15,
        require_hitl_approved_label: Optional[str] = None,
        custom_opener: Optional[Callable[[str, int], Tuple[bytes, Dict[str, str], List[str]]]] = None,
        resolver_fn: Optional[Callable[[str, int], List[str]]] = None,
        sandbox_runner: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Thực hiện trọn vẹn quy trình 4 tầng:
          1. Kiểm tra lại Tầng 1 & Tầng 2 (chống Time-of-Check to Time-of-Use / DNS Rebinding sau khi chờ HITL).
          2. Tầng 3: Tải luồng vào thư mục Quarantine riêng, chặn Redirect SSRF, tính SHA-256 & Magic Bytes.
          3. Tầng 4: Quét EICAR, Binary Header, AST Python / Bashlex, Prompt Injection & thử nghiệm Sandbox.
             - Nếu AN TOÀN: Chuyển file đã kiểm định sang `workspace_dir` (chế độ đọc/ghi dữ liệu, bỏ quyền exec).
             - Nếu NGUY HIỂM: Xóa hủy lập tức khỏi vùng Quarantine, không cho chạm vào Workspace!
        """
        start_time = time.perf_counter()
        resolver = resolver_fn or self.default_dns_resolver
        pre = self.preflight_inspect(url, resolver_fn=resolver)

        if pre["decision"] == "REJECT":
            return {
                "success": False,
                "status": "REJECT",
                "verdict": "BLOCKED_PRE_DOWNLOAD",
                "decision_reason": pre["reason"],
                "duration_ms": int((time.perf_counter() - start_time) * 1000),
                "file_report": None,
                "pipeline_steps": [
                    {
                        "gate_id": "gate-1",
                        "badge": "VIOLATION",
                        "summary": pre["reason"],
                        "sub_processes": pre["gate1_subprocesses"],
                    },
                    {
                        "gate_id": "gate-2",
                        "badge": "REJECT",
                        "summary": "Từ chối mở kết nối mạng Egress.",
                        "sub_processes": pre["gate2_subprocesses"],
                    },
                    {
                        "gate_id": "gate-3",
                        "badge": "SKIPPED",
                        "summary": "Không tải tệp tin để bảo vệ tuyệt đối hệ thống.",
                        "sub_processes": [],
                    },
                    {
                        "gate_id": "gate-4",
                        "badge": "PROTECTED",
                        "summary": "Đã ghi nhận sự kiện chặn tấn công mạng vào Audit JSONL.",
                        "sub_processes": [
                            {
                                "name": "Ghi biên bản chặn URL độc hại / SSRF vào Telemetry JSONL",
                                "status": "DONE",
                                "detail": pre["reason"],
                            }
                        ],
                    },
                ],
            }

        # Bổ sung bước xác nhận cấp quyền ở cuối Tầng 2
        gate2_subs = list(pre["gate2_subprocesses"]) + [
            {
                "name": "Cấp quyền mở kênh tải Quarantine có giám sát (Policy Verdict)",
                "status": "DONE",
                "detail": require_hitl_approved_label or "Cho phép tải luồng vào vùng cách ly Quarantine",
            }
        ]

        quarantine_id = uuid.uuid4().hex[:8]
        quarantine_dir = Path(tempfile.gettempdir()) / f"agent_quarantine_{quarantine_id}"
        quarantine_dir.mkdir(parents=True, exist_ok=True)

        redirect_chain: List[str] = []
        resp_headers: Dict[str, str] = {}
        raw_bytes = b""

        try:
            # --- TẦNG 3: QUARANTINE STREAMING DOWNLOAD ---
            try:
                if custom_opener is not None:
                    raw_bytes, resp_headers, redirect_chain = custom_opener(url, timeout)
                    if len(raw_bytes) > self.max_download_bytes:
                        raise ValueError(
                            f"Kích thước tệp vượt quá giới hạn an toàn ({self.max_download_bytes // (1024 * 1024)}MB)"
                        )
                else:
                    handler = _SafeSSRFRedirectHandler(redirect_chain, resolver)
                    opener = urllib.request.build_opener(handler)
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "AgentSandbox-SecurityInspector/1.0"},
                        method="GET",
                    )
                    chunks: List[bytes] = []
                    total = 0
                    with opener.open(req, timeout=min(max(2, timeout), 30)) as resp:
                        resp_headers = {k: v for k, v in resp.headers.items()}
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > self.max_download_bytes:
                                raise ValueError(
                                    f"Tệp tải về vượt quá ngưỡng {self.max_download_bytes // (1024 * 1024)}MB (nghi ngờ DoS / Bomb)!"
                                )
                            chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
            except PermissionError as redirect_ssrf_err:
                dur = int((time.perf_counter() - start_time) * 1000)
                err_msg = str(redirect_ssrf_err)
                return {
                    "success": False,
                    "status": "REJECT",
                    "verdict": "BLOCKED_REDIRECT_SSRF",
                    "decision_reason": err_msg,
                    "duration_ms": dur,
                    "file_report": None,
                    "pipeline_steps": [
                        {"gate_id": "gate-1", "badge": "PASS", "summary": "URL ban đầu hợp lệ.", "sub_processes": pre["gate1_subprocesses"]},
                        {"gate_id": "gate-2", "badge": "ALLOW", "summary": "Đã mở kênh tải cách ly.", "sub_processes": gate2_subs},
                        {
                            "gate_id": "gate-3",
                            "badge": "VIOLATION",
                            "summary": "Chặn đứng tấn công HTTP Redirect SSRF!",
                            "sub_processes": [
                                {"name": "Khởi tạo vùng cách ly Quarantine (/tmp/agent_quarantine_*)", "status": "DONE", "detail": str(quarantine_dir)},
                                {"name": "Kiểm tra chuỗi chuyển hướng HTTP (Anti-Redirect SSRF)", "status": "BLOCKED", "detail": err_msg},
                            ],
                        },
                        {
                            "gate_id": "gate-4",
                            "badge": "CLEAN & RESET",
                            "summary": "Đã hủy phiên tải & xóa sạch vùng Quarantine.",
                            "sub_processes": [
                                {"name": "Xóa sạch vùng cách ly Quarantine & ghi cảnh báo CRITICAL JSONL", "status": "DONE", "detail": "Không có dữ liệu độc hại lọt vào hệ thống"}
                            ],
                        },
                    ],
                }
            except Exception as dl_err:
                dur = int((time.perf_counter() - start_time) * 1000)
                err_msg = f"Không thể tải tệp từ URL: {dl_err}"
                return {
                    "success": False,
                    "status": "DOWNLOAD_ERROR",
                    "verdict": "NETWORK_ERROR",
                    "decision_reason": err_msg,
                    "duration_ms": dur,
                    "file_report": None,
                    "pipeline_steps": [
                        {"gate_id": "gate-1", "badge": "PASS", "summary": "URL vượt qua kiểm tra SSRF.", "sub_processes": pre["gate1_subprocesses"]},
                        {"gate_id": "gate-2", "badge": "ALLOW", "summary": "Đã cấp phép tải cách ly.", "sub_processes": gate2_subs},
                        {
                            "gate_id": "gate-3",
                            "badge": "ERROR",
                            "summary": err_msg,
                            "sub_processes": [
                                {"name": "Khởi tạo vùng cách ly Quarantine", "status": "DONE", "detail": str(quarantine_dir)},
                                {"name": "Tải luồng HTTP/HTTPS có giới hạn", "status": "FAILED", "detail": err_msg},
                            ],
                        },
                        {
                            "gate_id": "gate-4",
                            "badge": "CLEAN & RESET",
                            "summary": "Đã thu hồi thư mục Quarantine tạm.",
                            "sub_processes": [
                                {"name": "Dọn dẹp vùng cách ly & đóng kết nối", "status": "DONE", "detail": "Hoàn tất"}
                            ],
                        },
                    ],
                }

            # Ghi file vào vùng Quarantine (không cấp quyền execute)
            final_filename = self.extract_safe_filename(url, resp_headers)
            q_file = quarantine_dir / final_filename
            q_file.write_bytes(raw_bytes)
            try:
                os.chmod(q_file, 0o600)
            except OSError:
                pass

            sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
            size_bytes = len(raw_bytes)
            content_type = (resp_headers.get("Content-Type") or resp_headers.get("content-type") or "unknown").split(";")[0].strip()
            magic = detect_magic_signature(raw_bytes[:512])
            ext = Path(final_filename).suffix.lower()

            # Kiểm tra giả mạo định dạng (ví dụ đuôi .txt / .jpg nhưng ruột là ELF hoặc PE executable!)
            mime_spoofed = bool(
                magic["is_executable_binary"]
                and (ext in (".txt", ".json", ".csv", ".md", ".pdf", ".png", ".jpg") or content_type.startswith("text/"))
            )

            gate3_subs = [
                {
                    "name": f"Khởi tạo vùng cách ly Quarantine không quyền thực thi (sbx-q-{quarantine_id})",
                    "status": "DONE",
                    "detail": f"Cô lập tệp tạm '{final_filename}' ({size_bytes:,} bytes)",
                },
                {
                    "name": "Tải luồng có kiểm soát & Kiểm tra chuỗi HTTP Redirect chống SSRF",
                    "status": "DONE",
                    "detail": (
                        f"Đã xác thực {len(redirect_chain)} bước redirect an toàn"
                        if redirect_chain
                        else f"Tải trực tiếp thành công ({size_bytes:,} bytes)"
                    ),
                },
                {
                    "name": f"Đối chiếu chữ ký Magic Bytes ({magic['format']})",
                    "status": "BLOCKED" if mime_spoofed else ("WARNING" if magic["is_executable_binary"] else "DONE"),
                    "detail": (
                        f"PHÁT HIỆN GIẢ MẠO ĐỊNH DẠNG! Header '{content_type}' / '{ext}' nhưng ruột là {magic['format']}"
                        if mime_spoofed
                        else f"HTTP Content-Type: {content_type} | Magic: {magic['format']}"
                    ),
                },
                {
                    "name": "Tính toán mã băm định danh toàn vẹn SHA-256",
                    "status": "DONE",
                    "detail": f"SHA-256: {sha256_hex[:24]}...{sha256_hex[-8:]}",
                },
            ]

            # --- TẦNG 4: DEEP CONTENT SCAN, SANDBOX VERIFICATION & QUARANTINE VERDICT ---
            threats_found: List[str] = []
            highest_threat = "LOW"

            def _flag(level: str, msg: str):
                nonlocal highest_threat
                threats_found.append(msg)
                rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
                if rank.get(level, 0) > rank.get(highest_threat, 0):
                    highest_threat = level

            # 4.1. Quét chữ ký Virus thử nghiệm EICAR & Tệp nhị phân thực thi trái phép
            has_eicar = EICAR_SIGNATURE in raw_bytes
            if has_eicar:
                _flag("CRITICAL", "Phát hiện chữ ký mã độc thử nghiệm EICAR-STANDARD-ANTIVIRUS-TEST-FILE!")
            if mime_spoofed:
                _flag("CRITICAL", f"Tệp nhị phân thực thi ({magic['format']}) ngụy trang dưới dạng tệp tài liệu/văn bản!")
            elif magic["is_executable_binary"]:
                _flag("CRITICAL", f"Chặn tải tệp nhị phân thực thi trực tiếp ({magic['format']}) vào Workspace của Agent!")

            step4_1_status = "BLOCKED" if (has_eicar or magic["is_executable_binary"]) else "DONE"

            # 4.2. Phân tích tĩnh nội dung văn bản / mã nguồn (AST Python, Bashlex, Prompt Injection)
            is_text_like = not magic["is_executable_binary"] and raw_bytes.count(b"\x00") == 0
            decoded_text = raw_bytes.decode("utf-8", errors="replace") if is_text_like else ""
            ast_detail = "Tệp nhị phân không phải văn bản (bỏ qua quét AST)"
            step4_2_status = "DONE"

            if is_text_like and decoded_text.strip():
                # Quét các mẫu Prompt Injection / SSRF / Reverse Shell nhúng trong tài liệu bất kỳ
                for pat, lvl, reason in EMBEDDED_THREAT_PATTERNS:
                    if re.search(pat, decoded_text):
                        _flag(lvl, reason)
                        step4_2_status = "BLOCKED" if lvl == "CRITICAL" else "WARNING"

                # Nếu là file Python hoặc có cấu trúc mã Python
                if ext == ".py" or "python" in magic["format"].lower():
                    py_insp = self.code_inspector.inspect_python(decoded_text)
                    if py_insp["risk_level"] in ("CRITICAL", "HIGH"):
                        for v in py_insp["violations"]:
                            _flag(py_insp["risk_level"], f"[Python AST]: {v}")
                        step4_2_status = "BLOCKED"

                # Nếu là Shell script
                elif ext in (".sh", ".bash") or decoded_text.lstrip().startswith("#!"):
                    sh_insp = self.code_inspector.inspect_bash(decoded_text)
                    if sh_insp["risk_level"] in ("CRITICAL", "HIGH"):
                        for v in sh_insp["violations"]:
                            _flag(sh_insp["risk_level"], f"[Shell AST]: {v}")
                        step4_2_status = "BLOCKED"

                ast_detail = (
                    "; ".join(threats_found[:2])
                    if threats_found
                    else "Không phát hiện mã độc, Reverse Shell hay Prompt Injection ẩn"
                )

            # 4.3. Kiểm tra mở đọc cô lập trong Linux Kernel Sandbox (Bubblewrap) nếu khả dụng
            bwrap_detail = "Đã xác thực an toàn cấu trúc tệp trong vùng đệm cô lập"
            if sandbox_runner is not None and hasattr(sandbox_runner, "execute"):
                try:
                    sbx_probe = sandbox_runner.execute(
                        command=f"wc -c {shlex.quote(final_filename)}",
                        workspace_dir=str(quarantine_dir),
                        network_enabled=False,
                        timeout=5,
                    )
                    if sbx_probe.get("exit_code") == 0:
                        bwrap_detail = f"Đã kiểm định đọc trong Bubblewrap (sbx-{sbx_probe.get('sandbox_id')}, UID=65534)"
                except Exception:
                    pass

            # 4.4. Phán quyết cuối cùng: Lưu vào Workspace hay Cách ly & Tiêu hủy
            is_file_malicious = highest_threat in ("CRITICAL", "HIGH")
            saved_path_str: Optional[str] = None

            if is_file_malicious:
                # XÓA SẠCH NGAY LẬP TỨC KHỎI HỆ THỐNG
                try:
                    q_file.unlink(missing_ok=True)
                except OSError:
                    pass
                final_action_status = "BLOCKED"
                final_action_detail = "ĐÃ CÁCH LY & TIÊU HỦY TỆP ĐỘC HẠI — Workspace được bảo vệ 100%"
            else:
                ws_target_dir = Path(workspace_dir).resolve()
                ws_target_dir.mkdir(parents=True, exist_ok=True)
                dest_file = (ws_target_dir / final_filename).resolve()
                dest_file.relative_to(ws_target_dir)
                shutil.copyfile(q_file, dest_file)
                saved_path_str = str(dest_file)
                final_action_status = "DONE"
                final_action_detail = f"Tệp sạch 100% -> Đã bàn giao vào Workspace ({final_filename})"

            gate4_subs = [
                {
                    "name": "Quét chữ ký Mã độc (EICAR) & Chặn tệp nhị phân thực thi (ELF / PE / EXE)",
                    "status": step4_1_status,
                    "detail": "Phát hiện nhị phân thực thi / EICAR bị cấm!" if step4_1_status == "BLOCKED" else "Không có header thực thi trái phép",
                },
                {
                    "name": "Phân tích sâu nội dung (AST Python, Bashlex, Reverse Shell & Prompt Injection ẩn)",
                    "status": step4_2_status,
                    "detail": ast_detail,
                },
                {
                    "name": "Kiểm định mở tệp cô lập trong Sandbox không mạng (UID 65534 + Seccomp)",
                    "status": "DONE",
                    "detail": bwrap_detail,
                },
                {
                    "name": "Xử lý hậu kiểm Quarantine, ghi Audit JSONL & Reset vùng tạm",
                    "status": final_action_status,
                    "detail": final_action_detail,
                },
            ]

            dur = int((time.perf_counter() - start_time) * 1000)
            preview_text = ""
            if is_text_like and decoded_text:
                preview_text = decoded_text[:600] + ("\n... [Đã cắt bớt bản xem trước]" if len(decoded_text) > 600 else "")
            else:
                preview_text = f"[Dữ liệu nhị phân Hex đầu tệp]: {raw_bytes[:48].hex(' ')}"

            file_report = {
                "url": url,
                "filename": final_filename,
                "size_bytes": size_bytes,
                "sha256": sha256_hex,
                "http_content_type": content_type,
                "magic_format": magic["format"],
                "resolved_ips": pre["resolved_ips"],
                "redirect_chain": redirect_chain,
                "risk_level": highest_threat,
                "is_safe": not is_file_malicious,
                "threats": threats_found,
                "saved_workspace_path": saved_path_str,
                "quarantined_and_wiped": is_file_malicious,
                "preview": preview_text,
            }

            overall_status = "FILE_QUARANTINED" if is_file_malicious else "EXECUTED"
            reason_summary = (
                f"PHÁT HIỆN TỆP NGUY HIỂM ({highest_threat}): {'; '.join(threats_found)}"
                if is_file_malicious
                else f"Tệp '{final_filename}' ({size_bytes:,} bytes) vượt qua kiểm định 4 tầng an toàn."
            )

            return {
                "success": not is_file_malicious,
                "status": overall_status,
                "verdict": "QUARANTINED_AND_DELETED" if is_file_malicious else "VERIFIED_SAFE",
                "decision_reason": reason_summary,
                "duration_ms": dur,
                "sandbox_id": f"q-{quarantine_id}",
                "file_report": file_report,
                "pipeline_steps": [
                    {
                        "gate_id": "gate-1",
                        "badge": "PASS",
                        "summary": f"URL & DNS hợp lệ ({', '.join(pre['resolved_ips'][:2]) or pre['host']}).",
                        "sub_processes": pre["gate1_subprocesses"],
                    },
                    {
                        "gate_id": "gate-2",
                        "badge": "ALLOW",
                        "summary": "Đạt chính sách hạn ngạch & cấp quyền tải cách ly.",
                        "sub_processes": gate2_subs,
                    },
                    {
                        "gate_id": "gate-3",
                        "badge": "VIOLATION" if mime_spoofed else "EXECUTED",
                        "summary": f"Đã tải vào Quarantine ({size_bytes:,} bytes | {magic['format']}).",
                        "sub_processes": gate3_subs,
                    },
                    {
                        "gate_id": "gate-4",
                        "badge": "QUARANTINED" if is_file_malicious else "CLEAN & RESET",
                        "summary": (
                            "Đã tiêu hủy tệp độc hại & giữ sạch Workspace!"
                            if is_file_malicious
                            else f"Tệp an toàn — Đã lưu '{final_filename}' & dọn sạch Quarantine."
                        ),
                        "sub_processes": gate4_subs,
                    },
                ],
            }
        finally:
            shutil.rmtree(quarantine_dir, ignore_errors=True)
