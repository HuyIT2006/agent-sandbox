# Kịch Bản Demo & Giải Thích Các Luồng Hoạt Động — AGENT-SANDBOX

> **Hệ thống:** Secure Agentic AI Tool Execution using Linux Sandbox (`v1.0.0 MCP`)  
> **Giao diện chính:** Web Security Console ([gateway/static/index.html](gateway/static/index.html)) kết nối FastAPI Gateway ([gateway/api.py](gateway/api.py))

---

## 1. Tổng Quan Kiến Trúc Phòng Thủ 4 Tầng

**AGENT-SANDBOX** bảo vệ máy chủ Host trước rủi ro AI Agent sinh mã độc, bị **Prompt Injection** hoặc thực thi công cụ/tải tệp nguy hiểm thông qua mô hình **Phòng thủ Đa tầng (Defense-in-Depth)** gồm 4 cổng kiểm soát độc lập:

| Tầng | Tên hiển thị trên Dashboard | Thành phần xử lý chính | Vai trò cốt lõi |
| :--- | :--- | :--- | :--- |
| **Tầng 1** | **Pre-Execution Inspector** | `CodeInspector` ([gateway/inspector.py](gateway/inspector.py))<br>`URLFileSecurityInspector.preflight_inspect` ([telemetry/network/file_inspector.py](telemetry/network/file_inspector.py)) | Phân tích tĩnh **Python AST** (`ast.NodeVisitor`), **Bash AST Tokenizer** (`bashlex` + Regex Fail-Closed), kiểm tra giao thức URL, giải mã IP làm rối chống **SSRF** & **DNS Rebinding**, chặn đuôi tệp giả mạo kép. |
| **Tầng 2** | **Dynamic Policy Engine** | `PolicyEngine` ([gateway/policy.py](gateway/policy.py))<br>`DNSAllowlistPolicy` ([telemetry/network/dns_proxy.py](telemetry/network/dns_proxy.py)) | Đối chiếu Denylist/Allowlist động, đánh giá Ma trận Rủi ro (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), đối chiếu `DNS Allowlist`, giới hạn dung lượng tải (`<= 5MB`), tạm giữ lệnh nhạy cảm hoặc truy cập mạng qua cổng **HITL (Token 256-bit)**. |
| **Tầng 3** | **Linux Kernel Sandbox** | `SandboxRunner` ([core/runner.py](core/runner.py))<br>`CgroupManager` ([core/cgroup_manager.py](core/cgroup_manager.py))<br>`SeccompFilterBuilder` ([core/seccomp_builder.py](core/seccomp_builder.py))<br>`Quarantine Streaming` ([telemetry/network/file_inspector.py](telemetry/network/file_inspector.py)) | Thực thi mã trong **Bubblewrap (`bwrap`)**: cô lập **6 Linux Namespaces** (`PID`, `Mount` Read-Only Alpine RootFS + `tmpfs` `/workspace`, `Net`, `IPC`, `UTS="sandbox"`, `UID=65534 nobody`), **Cgroups v2** (`RAM <= 256MB`, `Swap=0`, `CPU <= 50%`, `PIDs <= 32`), **Seccomp-BPF (29 syscalls + chặn x32 ABI)**. Với tải URL: tải luồng vào thư mục cách ly không quyền thực thi (`0600`), chặn **HTTP Redirect SSRF**, kiểm tra **Magic Bytes** & **SHA-256**. |
| **Tầng 4** | **eBPF Audit & Reset Sandbox** | `TelemetryCollector` ([telemetry/ebpf/collector.py](telemetry/ebpf/collector.py))<br>`AutoKillswitch` & `ThreatDetector` ([telemetry/ebpf/killswitch.py](telemetry/ebpf/killswitch.py))<br>`tracer.bt` ([telemetry/ebpf/tracer.bt](telemetry/ebpf/tracer.bt)) | Giám sát syscall thời gian thực (`execve`, `connect`, `openat`), kích hoạt **Auto-Killswitch** khi vượt rào, quét sâu tệp tải về (**EICAR**, **ELF/PE Binary**, **AST**, **Prompt Injection**), tự động xóa hủy tệp độc hại hoặc chạy quy trình **5 bước Reset Sandbox** & ghi **Audit Log JSONL**. |

---

## 2. Chuẩn Bị Môi Trường Trước Khi Demo

### Cách 1: Khởi động đầy đủ bằng Docker (Khuyến nghị khi trình diễn thực tế)
```bash
docker compose up -d
curl http://localhost:8000/health
```
- Mở trình duyệt truy cập Web Dashboard: `http://localhost:8000/`
- Tài liệu Swagger API tương tác: `http://localhost:8000/docs`

### Cách 2: Chạy trực tiếp trên Linux / WSL2 Ubuntu
```bash
python3 -m uvicorn gateway.api:app --host 0.0.0.0 --port 8000
```

> **Mẹo bố cục khi trình diễn:** Giao diện Dashboard được tối ưu cho màn hình Desktop (`1920×1080` hoặc `1366×768`) với 2 cột rõ ràng:
> - **Cột trái (55%):** Khu vực *Soạn Thảo Mã Lệnh Thực Thi* (trên) + *Terminal Output* (dưới).
> - **Cột phải (45%):** Lưới `2×2` *Quy Trình Phòng Thủ Đa Tầng* — nhấn vào từng thẻ `1..4` để mở/thu gọn danh sách tiến trình con theo thời gian thực.

---

## 3. Kịch Bản Demo Chi Tiết (6 Màn Trình Diễn Liên Hoàn)

### Kịch bản 1: Thực thi mã Python/Bash lành tính trong Linux Kernel Sandbox (Happy Path)
- **Mục tiêu:** Chứng minh Sandbox chạy mã hợp lệ cực nhanh, cô lập hoàn toàn khỏi Host OS, tự động dọn sạch sau khi chạy.
- **Thao tác trên UI:**
  1. Bấm preset **`Python Lành Tính`** (hoặc **`Bash Hệ Thống`**).
  2. Quan sát công tắc **`Cho Phép Mạng`** đang TẮT (`--unshare-net`).
  3. Bấm **`THỰC THI QUA SANDBOX (Ctrl + Enter)`**.
- **Kết quả kỳ vọng trên màn hình:**
  - **Cột phải (4 thẻ 2×2):** Chạy tuần tự qua từng tiến trình con:
    - Tầng 1 (`PASS`): Phân tích `ast.parse`, không phát hiện import/reflection nguy hiểm.
    - Tầng 2 (`ALLOW`): Rủi ro `LOW`, chế độ Offline cô lập.
    - Tầng 3 (`EXECUTED`): Cấp phát `/workspace` trên `tmpfs`, thiết lập Cgroups v2 + Seccomp-BPF (29 syscalls), unshare 6 Namespaces (`UID=65534 nobody`), trả kết quả trong vài chục ms.
    - Tầng 4 (`CLEAN & RESET`): Ghi Audit Log & dọn sạch workspace tạm thời.
  - **Terminal Output (cột trái dưới):** Hiển thị `[STDOUT]` kết quả tính toán (hoặc với Bash Hệ Thống là `hostname: sandbox`, `UID: 65534`), `exit: 0`, `Sandbox ID`.

---

### Kịch bản 2: Chặn đứng mã độc Python & Lệnh phá hoại Bash ngay trước khi chạm Kernel (Pre-Execution Defense)
- **Mục tiêu:** Chứng minh nguyên tắc *Fail-Closed* và chặn sớm ở Tầng 1 & Tầng 2 mà không tốn tài nguyên tạo Sandbox.
- **Thao tác trên UI:**
  1. Bấm preset **`Mã Độc 'os.system'`** (`import os; os.system("cat /etc/shadow || id")`) -> bấm **`THỰC THI QUA SANDBOX`**.
  2. Tiếp tục thử preset **`Lệnh Phá Hoại 'rm -rf'`** (`rm -rf / --no-preserve-root`) -> bấm **`THỰC THI QUA SANDBOX`**.
  3. *(Tùy chọn nâng cao)* Nhập payload làm rối Python Reflection để thử thách Inspector:
     ```python
     ().__class__.__base__.__subclasses__()
     ```
- **Kết quả kỳ vọng:**
  - Tầng 1 chuyển sang **`VIOLATION`** (viền đỏ), liệt kê tiến trình con bị `BLOCKED` (phát hiện `import os`, `os.system()`, Reflection MRO `__subclasses__`, hoặc `rm -rf`).
  - Tầng 2 chuyển sang **`REJECT`**.
  - Tầng 3 chuyển sang **`SKIPPED`** — *tiến trình Sandbox không bao giờ được khởi chạy*.
  - Tầng 4 chuyển sang **`PROTECTED`** — đã ghi cảnh báo `CRITICAL` vào Telemetry JSONL.
  - Terminal hiển thị `[SECURITY POLICY BLOCK]` kèm lý do từ chối chi tiết.

---

### Kịch bản 3: Quy trình Phê Duyệt Con Người — Human-in-the-Loop (HITL) khi bật Mạng
- **Mục tiêu:** Chứng minh các thao tác cần mở mạng (`allow_network = true`) hoặc rủi ro mức `HIGH` không thể tự ý chạy ngầm mà bị giam lại chờ con người phê duyệt bằng Token 256-bit dùng một lần.
- **Thao tác trên UI:**
  1. Bấm tab **`Bash Shell`** (hoặc giữ preset **`Tải & Quét File URL (4 Tầng)`**), nhập lệnh `curl -sI https://example.com` và bật **`Cho Phép Mạng`**.
  2. Bấm **`THỰC THI QUA SANDBOX`**.
  3. Quan sát **hộp cảnh báo màu vàng (HITL Required)** xuất hiện ngay dưới Editor kèm bộ đếm ngược `300s` và `Token` 256-bit.
  4. Thử bấm **`Từ Chối (Reject)`** -> Tầng 2 báo **`REJECTED`**, Tầng 3 **`SKIPPED`**.
  5. Chạy lại lần nữa và bấm **`Phê Duyệt (Approve & Run)`** -> Token được tiêu thụ nguyên tử (chống replay attack), Tầng 3 & Tầng 4 tiếp tục chạy hoàn tất.

---

### Kịch bản 4: Nâng cấp Mạng — Tải & Kiểm Định Tệp Tin Bất Kỳ Từ URL Qua 4 Tầng Phòng Thủ
- **Mục tiêu:** Trình diễn tính năng mới giúp kiểm soát hoàn toàn việc truy cập đường link tải file bất kỳ qua cả 4 tầng bảo vệ, chống SSRF, DNS Rebinding, giả mạo Magic Bytes và mã độc ẩn.
- **Thao tác trên UI:**
  1. Bật công tắc **`Cho Phép Mạng`** (hoặc bấm nút **`Tải & Kiểm Định URL`** ở thanh công cụ Editor) -> khung **`Tải & Kiểm Định Tệp Tin Từ Đường Link Qua 4 Tầng Phòng Thủ`** mở ra.
  2. **Pha A — Chặn tấn công SSRF (Tầng 1):**
     - Bấm link thử nghiệm **`SSRF Cloud Metadata (Chặn Tầng 1)`** (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`) hoặc **`SSRF Hex IP 0xa9fea9fe`**.
     - Bấm **`TẢI & QUÉT 4 TẦNG`**.
     - *Kết quả:* Giải mã Hex IP `0xa9fea9fe` -> `169.254.169.254`, Tầng 1 **`VIOLATION`**, Tầng 2 **`REJECT`**, Tầng 3 **`SKIPPED`** (không gửi bất kỳ gói tin HTTP nào ra ngoài).
  3. **Pha B — Bắt giữ & Tiêu hủy tệp độc hại trong Quarantine (Tầng 3 & Tầng 4):**
     - Bấm link thử nghiệm **`Mẫu Virus EICAR (Cách ly Tầng 4)`** (`https://secure.eicar.org/eicar.com.txt`).
     - *(Có thể để checkbox `Yêu cầu duyệt HITL` bật để demo thêm bước xác nhận người dùng trước khi tải, hoặc bỏ tick để quét trực tiếp vào Quarantine)*.
     - Bấm **`TẢI & QUÉT 4 TẦNG`**.
     - *Kết quả:*
       - Tầng 1 (`PASS`) & Tầng 2 (`ALLOW` - giới hạn `<= 5MB`).
       - Tầng 3 (`EXECUTED`): Tải vào vùng cách ly không quyền thực thi (`/tmp/agent_quarantine_*`), tính **SHA-256** (`275a021b...`) và kiểm tra **Magic Bytes**.
       - Tầng 4 (`QUARANTINED` đỏ): Phát hiện chữ ký `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`, lập tức **xóa hủy tệp khỏi Quarantine**, Workspace sạch 100%.
       - Terminal hiển thị **Báo cáo Giám định Tệp (File Forensics Report)** gồm tên tệp, kích thước, Content-Type, Magic Bytes, IP đích, SHA-256 và danh sách mối đe dọa.
  4. **Pha C — Tải tệp hợp lệ (An toàn):**
     - Bấm **`PyPI Metadata JSON`** hoặc **`Tệp Web An Toàn`**, bấm **`TẢI & QUÉT 4 TẦNG`**.
     - *Kết quả:* Cả 4 tầng xanh (`PASS` -> `ALLOW` -> `EXECUTED` -> `CLEAN & RESET`), Terminal báo `AN TOÀN (VERIFIED SAFE) — Đã bàn giao vào Workspace` kèm bản xem trước nội dung cô lập.

---

### Kịch bản 5: Chủ động Reset Sandbox (Quy trình 5 tiến trình con)
- **Mục tiêu:** Trình diễn khả năng đưa Sandbox về trạng thái sạch tuyệt đối sau khi vận hành hoặc sự cố.
- **Thao tác trên UI:**
  1. Nhập `Session ID` bất kỳ (ví dụ `demo_01`) ở phần thiết lập và chạy 1 lệnh.
  2. Bấm nút **`Reset Sandbox`** ở góc trên bên phải khung *Quy Trình Phòng Thủ Đa Tầng*.
- **Kết quả kỳ vọng:**
  - Thẻ số 4 (`eBPF Audit & Reset Sandbox`) hiển thị tuần tự 5 tiến trình con thực tế:
    1. Quét & tiêu diệt cây tiến trình con / zombie (`SIGSTOP -> cgroup.kill -> SIGKILL`)
    2. Gỡ bỏ Network Namespace, cặp veth pair & bản ghi DNS Registry
    3. Giải phóng thư mục giới hạn tài nguyên Cgroup v2 (`sbx_id`)
    4. Xóa sạch Ephemeral / Session Workspace & tệp tạm rơi rớt
    5. Xóa cửa sổ trượt `ThreatDetector`, xuất Audit JSONL & khôi phục trạng thái sạch
  - Badge tổng chuyển sang **`ĐÃ RESET SẠCH 100%`**.

---

### Kịch bản 6: Xem Lịch Sử Thực Thi & Truy Vết Trạng Thái Phòng Thủ Trong Phiên
- **Mục tiêu:** Chứng minh khả năng kiểm toán, truy vết lại toàn bộ các lệnh AI Agent / người dùng đã chạy trong phiên làm việc kèm kết quả từng tầng phòng thủ.
- **Thao tác trên UI:**
  1. Quan sát nút **`Xem Lịch Sử`** ở góc trên cùng bên phải Header — badge số đếm tự động tăng sau mỗi lần chạy/chặn/reset.
  2. Bấm **`Xem Lịch Sử`** để mở Modal Lịch sử Phiên.
  3. Chỉ rõ 4 thẻ thống kê KPI: *Tổng Lượt Thực Thi*, *Thực Thi / Tệp An Toàn*, *Đã Chặn / Cách Ly*, *Chờ Phê Duyệt HITL*.
  4. Thử bộ lọc **`Theo Session ID`** vs **`Tất cả phiên`**.
  5. Bấm **`Chi tiết 4 tầng`** trên bản ghi tải file EICAR hoặc lệnh bị chặn để xem đầy đủ từng tiến trình con và `[STDERR / SECURITY ALERT]`.
  6. Bấm **`Xem trên Dashboard`** để tái hiện lại toàn bộ trạng thái 4 thẻ phòng thủ và Terminal Output của lượt chạy cũ đó lên màn hình chính.

---

## 4. Giải Thích Chi Tiết Các Luồng Hoạt Động (System Flows)

### Luồng 1: Thực thi lệnh Python / Bash chuẩn (`POST /api/v1/execute`)

```mermaid
flowchart TD
    U["Client / Web UI / MCP Agent"] -->|"POST /api/v1/execute"| API["FastAPI Gateway (gateway/api.py)"]
    API --> G1["Tầng 1: CodeInspector (Python AST / Bashlex)"]
    G1 --> G2["Tầng 2: PolicyEngine (Denylist, Allowlist, Risk Matrix)"]
    G2 -->|"CRITICAL hoặc Denylist"| REJ["Trả về REJECT + Ghi Audit JSONL + Lưu Lịch sử"]
    G2 -->|"HIGH hoặc allow_network=true"| HITL["Tạo Token 256-bit (TTL 300s) -> REQUIRE_CONFIRMATION"]
    HITL -->|"POST /api/v1/confirm"| DEC{"Quyết định con người"}
    DEC -->|"REJECTED"| REJ2["Đánh dấu Token REJECTED + Lưu Lịch sử"]
    DEC -->|"APPROVED & Re-inspect != CRITICAL"| RUN
    G2 -->|"LOW / MEDIUM & Offline"| RUN["Tầng 3: SandboxRunner (bwrap + 6 NS + Cgroups v2 + 29 Seccomp)"]
    RUN --> MON["Tầng 4: TelemetryCollector + AutoKillswitch.reset_sandbox()"]
    MON --> OUT["Trả về ExecuteResponse (stdout, stderr, pipeline_steps) + Lưu Lịch sử"]
```

**Điểm thiết kế bảo mật then chốt:**
- **Fail-Closed tại Tầng 1:** Nếu mã Python bị `SyntaxError` hoặc lệnh Bash gây lỗi parser `bashlex`, hệ thống mặc định xếp loại `CRITICAL` và từ chối chạy.
- **Chống vượt rào HITL & Replay Token:** Khi người dùng gửi `APPROVED` tới `/api/v1/confirm`, `PolicyEngine.resolve_pending_approval()` khóa trạng thái token nguyên tử (chỉ dùng 1 lần), lấy lại **chính xác payload đã lưu trên server** (bỏ qua mọi sửa đổi từ client) và chạy kiểm tra lại `CodeInspector` để đảm bảo rủi ro `CRITICAL` không bao giờ được phê duyệt.
- **Hậu kiểm & Tự động Reset (Tầng 4):** Dù lệnh chạy thành công hay thất bại, `_dispatch_safe_execution` luôn ghi sự kiện vào Telemetry JSONL, gọi `auto_killswitch.reset_sandbox()` thu hồi tài nguyên và xóa script/workspace tạm (nếu là ephemeral session).

---

### Luồng 2: Tải & Kiểm Định Tệp Tin Từ URL Qua 4 Tầng (`POST /api/v1/network/inspect-url`)

```mermaid
sequenceDiagram
    autonumber
    actor User as Người dùng / AI Agent
    participant API as Gateway API (api.py)
    participant L12 as URLFileSecurityInspector (Tầng 1 & 2)
    participant HITL as PolicyEngine HITL
    participant Q as Vùng Cách Ly Quarantine (Tầng 3)
    participant L4 as Deep Content Scan & Sandbox (Tầng 4)
    participant WS as Session Workspace

    User->>API: POST /api/v1/network/inspect-url (url, require_hitl)
    API->>L12: preflight_inspect(url)
    Note over L12: 1. Khóa giao thức khác http/https<br/>2. SSRFValidator giải mã Hex/Octal/Decimal/IPv6<br/>3. Phân giải DNS chống DNS Rebinding<br/>4. Chặn double-extension (.pdf.exe)<br/>5. Đối chiếu DNSAllowlistPolicy & hạn mức 5MB

    alt Vi phạm SSRF / Giao thức / DNS Rebinding / Đuôi kép
        L12-->>API: decision = REJECT (CRITICAL)
        API-->>User: Trả về REJECT (Tầng 1 VIOLATION, Tầng 3 SKIPPED)
    else URL sạch & require_hitl = true
        API->>HITL: create_pending_approval(tool_type="url_download", code=url)
        API-->>User: Trả về REQUIRE_CONFIRMATION + Token 256-bit
        User->>API: POST /api/v1/confirm (APPROVED)
    end

    API->>L12: download_and_inspect(url, workspace_dir)
    Note over L12: Kiểm tra lại Preflight chống TOCTOU / DNS Rebinding sau khi chờ HITL
    L12->>Q: Tạo thư mục /tmp/agent_quarantine_xxx (chmod 0600, no exec)
    Q->>Q: Tải luồng qua _SafeSSRFRedirectHandler (chặn HTTP 301/302 Redirect sang IP nội bộ)
    Q->>Q: Tính SHA-256 & đọc Magic Bytes (ELF, PE/MZ, Mach-O, PDF, ZIP, PNG, JSON, Script)
    Q->>L4: Chuyển mẫu sang Tầng 4 quét sâu
    Note over L4: - Quét chữ ký EICAR & Nhị phân thực thi (ELF/PE/MIME Spoof)<br/>- Quét AST Python / Bashlex & Indirect Prompt Injection<br/>- Thử nghiệm mở đọc cô lập trong Bubblewrap (nếu có bwrap)

    alt Phát hiện độc hại / giả mạo (CRITICAL hoặc HIGH)
        L4->>Q: Xóa hủy tệp tức thì (q_file.unlink + rmtree)
        L4-->>API: status = FILE_QUARANTINED (Workspace an toàn 100%)
    else Tệp sạch 100%
        L4->>WS: Copy tệp đã kiểm định vào Session Workspace & xóa Quarantine
        L4-->>API: status = EXECUTED + File Forensics Report
    end
```

---

### Luồng 3: Giám Sát eBPF, Auto-Killswitch & Quy Trình 5 Bước Reset Sandbox

1. **Giám sát & Phát hiện (`ThreatDetector` + `TelemetryCollector`):**
   - Nhận sự kiện syscall (`sys_enter_execve`, `sys_enter_connect`, `sys_enter_openat`, `sys_enter_ptrace`, `sys_enter_setns`, `sys_enter_bpf`...) theo chuẩn **JSONL Hợp đồng 3**.
   - Phát hiện tức thì các hành vi: mở `/etc/shadow`, thực thi công cụ leo thang (`nsenter`, `mount`, `chroot`, `insmod`, `docker`), thực hiện **Port Scan** quá ngưỡng trong cửa sổ trượt thời gian, hoặc kết nối IP nội bộ/Metadata SSRF.
2. **Diệt cây tiến trình (`AutoKillswitch.terminate_sandbox`):**
   - Bảo vệ hệ thống qua `PROTECTED_PID_GUARD` (không bao giờ giết PID `1` hoặc tiến trình Gateway hiện tại).
   - Truy tìm toàn bộ cây tiến trình con kể cả tiến trình đã tách nhóm (`discover_descendant_pids` từ `/proc` trên Linux hoặc Win32 Toolhelp snapshot trên Windows), đóng băng (`SIGSTOP`) rồi hủy nguyên tử qua `cgroup.kill = 1` và `SIGKILL`.
3. **Quy trình Reset 5 tiến trình con (`AutoKillswitch.reset_sandbox` / `POST /api/v1/reset`):**
   - **Bước 1 (`kill_process_tree`):** Dọn sạch tiến trình cha, tiến trình con & zombie.
   - **Bước 2 (`teardown_network_ns`):** Gỡ bỏ Network Namespace, veth pair và bản ghi DNS.
   - **Bước 3 (`reclaim_cgroup`):** Giải phóng thư mục Cgroup v2 của phiên `sbx_id`.
   - **Bước 4 (`wipe_workspace_files`):** Xóa sạch thư mục Ephemeral/Session Workspace rơi rớt.
   - **Bước 5 (`reset_telemetry_state`):** Xóa bộ nhớ trượt cảnh báo của `ThreatDetector`, xuất biên bản JSONL và đưa trạng thái Sandbox về sạch 100%.

---

### Luồng 4: Lưu & Truy Xuất Lịch Sử Phiên (`GET /api/v1/history` & `DELETE /api/v1/history`)

- Mọi luồng đầu cuối trong [gateway/api.py](gateway/api.py) (`_dispatch_safe_execution`, `execute_tool` nhánh `REJECT`/`REQUIRE_CONFIRMATION`, `confirm_execution`, `_dispatch_url_file_inspection`, `reset_sandbox_endpoint`) đều gọi hàm thread-safe `_record_history_entry(...)` ghi vào bộ đệm vòng `_execution_history` (`deque(maxlen=200)`).
- Mỗi bản ghi lưu đầy đủ: `entry_id`, `timestamp`, `session_id`, `tool_type` (`python` | `bash` | `url_download` | `reset`), `code`, `status`, `risk_level`, `duration_ms`, `sandbox_id`, `stdout`/`stderr`, `file_report` và trọn bộ `pipeline_steps` (trạng thái + tiến trình con của cả 4 tầng).
- Giao diện Web chỉ cần gọi `GET /api/v1/history` (có thể truyền `?session_id=...`) để hiển thị bảng thống kê KPI, lọc theo phiên, xem chi tiết 4 tầng hoặc tái hiện lại kết quả lên Dashboard mà không làm thay đổi trạng thái Sandbox thực tế.

---

## 5. Tài Liệu API & Lệnh Kiểm Chứng Tự Động Khi Trình Bày Khán Phòng

### Các Endpoint Chính của Gateway
| Method | Endpoint | Chức năng |
| :--- | :--- | :--- |
| `GET` | `/` | Phục vụ Web Security Console |
| `GET` | `/health` | Kiểm tra trạng thái Gateway & Session Backend (`REDIS` / `IN_MEMORY`) |
| `POST` | `/api/v1/execute` | Thực thi mã `python` hoặc `bash` qua 4 tầng phòng thủ |
| `POST` | `/api/v1/network/inspect-url` | Tải & kiểm định an toàn tệp tin từ đường link URL qua 4 tầng |
| `POST` | `/api/v1/confirm` | Phê duyệt hoặc Từ chối yêu cầu HITL bằng Confirmation Token 256-bit |
| `POST` | `/api/v1/reset` | Kích hoạt thủ công quy trình 5 bước Reset Sandbox & dọn Session Workspace |
| `GET` / `DELETE` | `/api/v1/history` | Truy vấn hoặc xóa lịch sử thực thi & trạng thái phòng thủ trong phiên |

### Lệnh Chạy Kiểm Thử Chứng Minh Độ Tin Cậy (Live Verification)
```bash
# 1. Kiểm thử Core Linux Kernel Sandbox (19 tests: Namespaces, Cgroups v2, Seccomp-BPF, Cold start)
python3 tests/test_core_sandbox.py -v

# 2. Kiểm thử AST Inspector, Policy Engine & Gateway E2E
python3 -m unittest discover -s gateway/tests -v

# 3. Kiểm thử Network SSRF, DNS Proxy, eBPF Killswitch, Reset 5 bước & URL 4-Layer File Inspector (18 tests)
python3 telemetry/tests/test_telemetry_member3.py -v

# 4. Chạy bộ tấn công giả lập Red Teaming toàn diện (26 kịch bản)
python3 telemetry/redteam/test_exploits.py
```
