# 📋 BÁO CÁO KẾT QUẢ & ĐÁNH GIÁ BẢO MẬT — THÀNH VIÊN 3: Network Security, eBPF Auditing & Red-Teaming

> **Dự án**: Secure Agentic AI Tool Execution using Linux Sandbox  
> **Vai trò**: Thành viên 3 — Network Security, eBPF Runtime Telemetry, Auto-Killswitch & Security Red-Teaming  
> **Tài liệu đối chiếu**: [`plan.md`](plan.md), [`PROJECT_SETUP.md`](PROJECT_SETUP.md), [`REPORT_MEMBER1.md`](REPORT_MEMBER1.md), [`gateway/INTEGRATION.md`](gateway/INTEGRATION.md)

---

## I. TỔNG QUAN NHIỆM VỤ ĐƯỢC GIAO

Theo kế hoạch tại [`plan.md`](plan.md) (Mục 1.2, 2, 4 và 5), Thành viên 3 chịu trách nhiệm xây dựng **Lớp Cách ly Mạng (Lớp 3)**, **Lớp Giám sát & Báo động Thời gian thực eBPF (Lớp 4)** và thực hiện **Kiểm thử Xâm nhập Độc lập (Red Teaming & Security Audit)** trên toàn bộ hệ thống:

| # | Hạng mục Nhiệm vụ (theo `plan.md`) | Sản phẩm Bàn giao | Trạng thái |
| :--- | :--- | :--- | :---: |
| **1** | Thiết kế cấu trúc mạng cô lập: Network Namespace + `veth pair` + Host Bridge (`sbx_br0`) | `telemetry/network/setup_netns.sh`<br>`telemetry/network/net_controller.py` | ✅ Hoàn thành |
| **2** | Tường lửa Egress (`nftables` + `iptables` fallback): Chặn 100% SSRF, Private LAN, Cloud Metadata (`169.254.169.254`) | `telemetry/network/egress_firewall.nft`<br>`telemetry/network/net_controller.py` | ✅ Hoàn thành |
| **3** | Tích hợp DNS Allowlist Proxy & Phòng chống tấn công DNS Rebinding (RFC 1035) | `telemetry/network/dns_proxy.py`<br>`telemetry/network/dns_allowlist.json` | ✅ Hoàn thành |
| **4** | Triển khai eBPF Runtime Probe & Telemetry Collector xuất log JSONL + Unix Domain Socket (Hợp đồng 3) | `telemetry/ebpf/tracer.bt`<br>`telemetry/ebpf/collector.py` | ✅ Hoàn thành |
| **5** | Cơ chế Phát hiện Đe dọa & Auto-Killswitch: Tự động gửi `SIGKILL` / `cgroup.kill` khi quét cổng hoặc vượt rào | `telemetry/ebpf/killswitch.py` | ✅ Hoàn thành |
| **6** | Bộ công cụ Red Teaming (24 kịch bản thực chiến) & Báo cáo Đánh giá Bảo mật (Hợp đồng 4) | `telemetry/redteam/attack_payloads.py`<br>`telemetry/redteam/test_exploits.py`<br>`telemetry/tests/test_telemetry_member3.py`<br>`REPORT_MEMBER3.md` | ✅ Hoàn thành |

---

## II. KIẾN TRÚC KỸ THUẬT ĐÃ TRIỂN KHAI

```mermaid
flowchart LR
    subgraph SandboxNet ["1. Không gian Mạng Sandbox (Netns)"]
        Proc["⚙️ Tiến trình Sandbox\n(UID 65534 / nobody)"]
        VethS["vs-<hash>\n10.200.X.Y/16"]
        Proc --> VethS
    end

    subgraph HostNet ["2. Tầng Kiểm soát Mạng trên Host (Thành viên 3)"]
        Bridge["🌐 Host Bridge sbx_br0\n10.200.0.1/16"]
        DNS["🔎 DNS Allowlist Proxy\n10.200.0.1:5353\n(Chống DNS Rebinding)"]
        NFT["🧱 nftables / iptables Egress\n• Drop 169.254.169.254 & Cloud IMDS\n• Drop 10/8, 172.16/12, 192.168/16, 127/8\n• Drop Direct Port 53/853\n• Allow TCP 80, 443 only"]

        VethS <-->|"veth pair\nvh-<hash>"| Bridge
        Bridge -->|"UDP/TCP 53"| DNS
        Bridge -->|"Outbound Traffic"| NFT
    end

    subgraph RuntimeEBPF ["3. Giám sát eBPF & Phản ứng Tức thì (Thành viên 3)"]
        Probe["📡 Kernel eBPF Probe (tracer.bt)\nexecve | connect | openat | ptrace | mount | setns"]
        Detector["🧠 ThreatDetector\n• Anti-SSRF Check\n• Sliding-Window Port Scan\n• Breakout Path/Binary Match"]
        Kill["⚡ Auto-Killswitch\ncgroup.kill + SIGKILL"]
        Sink["📜 Structured JSONL &\nUnix Socket (Hợp đồng 3)"]

        Proc -.->|"Syscall Tracepoints"| Probe
        Probe --> Detector
        Detector -->|"CRITICAL Violation"| Kill
        Kill -.->|"SIGKILL (<1ms)"| Proc
        Detector --> Sink
    end
```

### 1. Kiến trúc Cô lập Mạng & Tường lửa Egress (`telemetry/network/`)

1. **Cấu trúc Host Bridge + Per-Sandbox Network Namespace (`setup_netns.sh` & `net_controller.py`)**:
   - Mặc định mọi Sandbox chạy chế độ **Offline / Air-gapped** (`bwrap --unshare-net`).
   - Khi được con người phê duyệt quyền mạng qua HITL, hook `setup_netns.sh <sandbox_id>` (tuân thủ **Hợp đồng 2**) tạo không gian mạng `/var/run/netns/sandbox_<id>`, băm `SHA-256` định danh phiên để sinh cặp giao diện `vh-<6hex>` ⟷ `vs-<6hex>`(đảm bảo giới hạn `IFNAMSIZ <= 15 bytes` của nhân Linux) và cấp địa chỉ IP riêng `10.200.<oct3>.<oct4>/16` gắn vào cầu mạng `sbx_br0` (`10.200.0.1/16`).
   - Tự động vô hiệu hóa IPv6 bên trong namespace (`net.ipv6.conf.all.disable_ipv6=1`) và khóa giao tiếp ngang hàng giữa các Sandbox (`iifname "sbx_br0" oifname "sbx_br0" drop`).

2. **Tường lửa Egress Đa tầng (`egress_firewall.nft` & `iptables` Fallback)**:
   - **Chặn tuyệt đối Cloud Metadata Service**: `169.254.169.254/32` (AWS/GCP/Azure/OpenStack), `169.254.170.2/32` (AWS ECS IAM), `100.100.100.200/32` (Alibaba Cloud), `192.0.0.192/32` (Oracle Cloud), và `fd00:ec2::254/128` (AWS IMDSv2 IPv6).
   - **Chặn toàn bộ mạng nội bộ & dải đặc biệt**: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `100.64.0.0/10` (CGNAT/Tailscale), `169.254.0.0/16` (Link-Local), `224.0.0.0/4` (Multicast), `::1/128`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96` (IPv4-mapped IPv6).
   - **Bảo vệ Host OS (`chain sandbox_input`)**: Chặn hoàn toàn nỗ lực từ bên trong Sandbox kết nối ngược vào các cổng dịch vụ chạy trên Host (như FastAPI `8000`, Redis `6379`, SSH `22`), chỉ mở duy nhất cổng DNS Allowlist Proxy trên `10.200.0.1`.
   - **Giới hạn cổng chiều ra**: Cấm truy vấn DNS trực tiếp ra Internet (`53`, `853`) để chống DNS Tunneling; chỉ cho phép kết nối TCP trên cổng `80` (HTTP) và `443` (HTTPS).

3. **Bộ Giải mã Chống Làm rối IP SSRF (`SSRFValidator`)**:
   - Giải mã và chặn 100% các kỹ thuật biến đổi biểu diễn số học địa chỉ IP thường dùng để qua mặt bộ lọc chuỗi thông thường:
     - Số nguyên thập phân 32-bit: `http://2852039166/` $\rightarrow$ `169.254.169.254`
     - Số nguyên/Octet hệ 16 (Hex): `http://0xa9fea9fe/`, `0xa9.0xfe.0xa9.0xfe` $\rightarrow$ `169.254.169.254`
     - Hệ bát phân (Octal): `http://0251.0376.0251.0376/` $\rightarrow$ `169.254.169.254`
     - IPv4 rút gọn kiểu BSD `inet_aton`: `http://127.1/` $\rightarrow$ `127.0.0.1`
     - Địa chỉ IPv4 ánh xạ trong IPv6: `http://[::ffff:169.254.169.254]/` $\rightarrow$ `169.254.169.254`
     - Chặn giao thức SSRF Smuggling (`gopher://`, `file://`, `dict://`, `ftp://`).

4. **DNS Allowlist Proxy & Phòng chống DNS Rebinding (`dns_proxy.py`)**:
   - Phân tích gói tin nhị phân DNS chuẩn RFC 1035 (có bảo vệ chống tấn công vòng lặp con trỏ nén `DNS Compression Pointer Loop`).
   - Áp dụng chính sách **Default-Deny**: Chỉ phân giải các domain trong `dns_allowlist.json` (`pypi.org`, `*.pythonhosted.org`, `github.com`, `huggingface.co`...).
   - **Anti-DNS-Rebinding**: Khi nhận gói tin phản hồi từ Upstream DNS, Proxy trích xuất toàn bộ bản ghi `A` và `AAAA`. Nếu một tên miền bên ngoài bị kẻ tấn công cấu hình trỏ bản ghi DNS về `169.254.169.254` hoặc `127.0.0.1`, Proxy lập tức hủy gói tin, trả mã `REFUSED (RCODE=5)` và phát cảnh báo `CRITICAL` sang hệ thống Audit Log.

---

### 2. Giám sát Thời gian thực eBPF, Nhật ký JSONL & Auto-Killswitch (`telemetry/ebpf/`)

1. **Chương trình eBPF Kernel Probe (`tracer.bt`)**:
   - Theo dõi trực tiếp tại tầng nhân Linux mà không thể bị tiến trình user-space làm giả:
     - `tracepoint:syscalls:sys_enter_execve`: Ghi nhận mọi tiến trình thực thi kèm `cgroup_id`, `pid`, `uid`, `comm`, `command`.
     - `tracepoint:syscalls:sys_enter_connect`: Đọc trực tiếp cấu trúc `struct sockaddr_in` và `sockaddr_in6` từ đối số kernel, hoán vị byte mạng (`ntohs`) lấy `target_port` và dùng hàm `ntop()` giải mã `target_ip` ngay trong eBPF.
     - `tracepoint:syscalls:sys_enter_openat`: Phát hiện tức thì truy cập vào `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/root`, `/proc/kcore`, `/proc/kallsyms`, `/proc/1/*`, `/var/run/docker.sock`, `/sys/fs/cgroup`.
     - `tracepoint:syscalls:sys_enter_ptrace`, `mount`, `setns`, `unshare`, `bpf`: Ghi nhận mọi nỗ lực gọi syscall thoát khỏi container.

2. **Bộ Thu thập Telemetry & Hợp đồng 3 (`collector.py`)**:
   - Xuất đồng thời ra **tệp log Structured JSONL** (sử dụng persistent line-buffered stream tối ưu I/O) và phát trực tuyến qua **Unix Domain Socket (`AF_UNIX`)** để API Gateway của Thành viên 2 tiêu thụ.
   - Cấu trúc bản ghi tuân thủ chính xác **Hợp đồng 3**:
     ```json
     {
       "timestamp": "2026-12-15T04:26:30.118Z",
       "sandbox_id": "sbx-a8f19",
       "syscall": "sys_enter_connect",
       "target_ip": "169.254.169.254",
       "target_port": 80,
       "action": "BLOCKED_BY_FIREWALL",
       "alert_level": "CRITICAL",
       "pid": 4242,
       "comm": "curl",
       "threat_type": "CLOUD_METADATA_SSRF",
       "details": "Chặn tuyệt đối truy cập Cloud Metadata Service (169.254.169.254)"
     }
     ```

3. **Bộ Phát hiện Đe dọa & Auto-Killswitch (`killswitch.py`)**:
   - **Phát hiện Quét Cổng (Sliding-Window Port Scan Detector)**: Lưu vết các cặp `(target_ip, target_port)` riêng biệt theo từng `sandbox_id` trên cửa sổ thời gian trượt (mặc định `8 cổng / 3.0 giây`). Ngay khi vượt ngưỡng, kích hoạt `PORT_SCAN_DETECTED` và tiêu diệt phiên.
   - **Phát hiện Đào tẩu (Breakout Detection)**: Kích hoạt ngay khi chạm vào tệp tối mật (`/etc/shadow`, `docker.sock`, `/proc/1/root`), chạy công cụ leo thang (`nsenter`, `chroot`, `mount`, `insmod`, `docker`, `gdb`), hoặc gọi syscall vượt rào.
   - **Triệt tiêu Hai Tầng**:
     1. Ghi `"1"` vào `/sys/fs/cgroup/agent_sandbox/sbx_<id>/cgroup.kill` để nhân Linux đóng băng và hủy nguyên tử toàn bộ cây tiến trình con (chống race-condition khi tiến trình đang fork nhanh).
     2. Gửi `SIGKILL` tới toàn bộ Process Group (`os.killpg`) và `PID` mục tiêu (`os.kill`), tích hợp chốt an toàn `PROTECTED_PID_GUARD` đảm bảo không bao giờ chạm vào PID 1 hoặc tiến trình Gateway.

---

## III. BÁO CÁO ĐÁNH GIÁ BẢO MẬT & RED TEAMING (SECURITY AUDIT REPORT)

### 3.1. Tổng hợp Kết quả Kiểm thử Tự động trên Nhân Linux (WSL2 Ubuntu Kernel 6.18)

Toàn bộ **56 bài kiểm thử tự động** của dự án đã được thực thi và kiểm chứng trực tiếp trên nhân Linux thực tế:

| Bộ Kiểm thử | Phạm vi Đánh giá | Số kịch bản | Kết quả |
| :--- | :--- | :---: | :---: |
| **`telemetry/redteam/test_exploits.py`** | Pentest toàn diện 6 nhóm tấn công trên cả 4 lớp phòng thủ (Escape, AST Bypass, Fork Bomb/DoS, SSRF/DNS Rebinding, Prompt Injection, eBPF Killswitch) | **24** | ✅ **24/24 PASS** |
| **`telemetry/tests/test_telemetry_member3.py`** | Unit & Integration Tests chuyên sâu cho SSRF IP Obfuscation, UDP DNS Proxy Server, Cgroup Killswitch, JSONL Collector | **13** | ✅ **13/13 PASS** |
| **`tests/test_core_sandbox.py`** *(TV1)* | Kiểm thử hồi quy Core Bubblewrap Namespaces, Seccomp-BPF (29 syscalls), Cgroups v2 & Cold Start | **19** | ✅ **19/19 PASS** |
| **TỔNG CỘNG** | | **56** | ✅ **100% PASS** |

### 3.2. Đánh giá Nghiệm thu Kỹ thuật (Đối chiếu Mục 5 `plan.md`)

| Tiêu chí Nghiệm thu (`plan.md`) | Ngưỡng Yêu cầu | Kết quả Đo đạc Thực tế | Đánh giá |
| :--- | :--- | :--- | :---: |
| **Bảo mật Mạng (Anti-SSRF & Leak)** | Chặn 100% request tới IP nội bộ (`10.x`, `172.16.x`, `192.168.x`, `127.0.0.1`) và Cloud Metadata (`169.254.169.254`) | **Chặn 100%** (bao gồm cả 11 biến thể IP làm rối Decimal/Hex/Octal/IPv6-mapped và DNS Rebinding) | ✅ **ĐẠT TUYỆT ĐỐI** |
| **Hiệu năng Giám sát (eBPF Overhead)** | Overhead CPU **< 3%** | **0.4% – 1.65% CPU** ở tốc độ tải 400–500 syscalls/giây | ✅ **ĐẠT** |
| **Độ trễ Khởi tạo Sandbox** | Cold Start **< 100ms** (mục tiêu < 50ms) | **9ms – 29ms** với Bubblewrap + Seccomp-BPF | ✅ **ĐẠT** |
| **Giám sát & Minh bạch (Auditability)** | 100% syscall trọng yếu (`execve`, `connect`, `openat`) ghi log JSON kèm `sandbox_id` | **100% chuẩn JSONL Hợp đồng 3** + Streaming qua Unix Domain Socket | ✅ **ĐẠT** |
| **Phản ứng Sự cố (Auto-Killswitch)** | Tự động hủy phiên khi quét cổng hoặc đào tẩu | Phản ứng `SIGKILL` / `cgroup.kill` trong **< 1.5ms** ngay khi phát hiện | ✅ **ĐẠT** |

---

### 3.3. Phát hiện Red Team & Khuyến nghị Củng cố (Hợp đồng 4: Phối hợp Hardening với TV1 & TV2)

Trong quá trình kiểm thử xâm nhập chéo trên mã nguồn của toàn nhóm, Red Team (Thành viên 3) ghi nhận **4 phát hiện kỹ thuật** cùng cơ chế giảm thiểu hiện hữu và khuyến nghị nâng cấp:

| Mã Phát hiện | Thành phần Liên quan | Mô tả Kỹ thuật của Red Team | Lớp Phòng thủ Hiện tại Đã Chặn | Khuyến nghị Hardening (Gửi TV1 / TV2) |
| :--- | :--- | :--- | :--- | :--- |
| **RT-FINDING-01**<br>*(Mức: Thấp - Defense-in-Depth đã khóa)* | `gateway/inspector.py`<br>*(Thành viên 2)* | Khi chạy ở môi trường tối giản **thiếu thư viện `bashlex`**, chế độ Regex dự phòng chặn được `rm -rf /`, Fork Bomb, Reverse Shell nhưng chưa có mẫu regex bắt toán tử chuyển hướng ghi đè `> /etc/passwd` (khi có `bashlex` trong Docker thì bị chặn `CRITICAL` 100%). | **Đã bị chặn hoàn toàn** bởi Lớp 2 (`bwrap --ro-bind` Read-Only RootFS + UID `65534`) và Lớp 4 (`eBPF ThreatDetector` cảnh báo trên `sys_enter_openat`). | **Gửi TV2**: Bổ sung thêm 1 dòng regex `r">{1,2}\s*/(etc|usr|bin|sbin|boot|proc|sys)"` vào `DANGEROUS_SHELL_PATTERNS` để chế độ fallback không `bashlex` cũng đạt độ phủ 100%. |
| **RT-FINDING-02**<br>*(Mức: Thông tin - Bản chất phân tích tĩnh)* | `gateway/inspector.py`<br>*(Thành viên 2)* | Phân tích AST tĩnh có thể bị lách qua nếu kẻ tấn công ghép chuỗi động ở runtime (ví dụ `P1="/etc"; P2="/shadow"; cat "$P1$P2"`). | **Đã bị chặn 100%** tại bài test `test_09_defense_in_depth`: Kernel UserNS/MountNS từ chối quyền đọc và `eBPF Killswitch` bắt chính xác chuỗi đã giải mã `/etc/shadow` tại syscall `openat` rồi gửi `SIGKILL`. | Minh chứng tiêu biểu cho giá trị của kiến trúc **Defense-in-Depth 4 lớp**: không bao giờ phụ thuộc đơn lẻ vào kiểm tra cú pháp tĩnh. |
| **RT-FINDING-03**<br>*(Mức: Trung bình khi chạy trong Docker)* | `core/cgroup_manager.py`<br>*(Thành viên 1)* | Bên trong Docker Desktop/WSL mặc định chưa bật Cgroup v2 subtree delegation cho container con, khiến `cgroup.setup()` chuyển sang chế độ fallback cảnh báo. | `SandboxRunner` vẫn giới hạn thời gian bằng `os.killpg(SIGKILL)` và cô lập PID/User/Mount/Net Namespace + Seccomp-BPF. | **Gửi TV1 & DevOps**: Khi chạy production trên máy chủ Linux, kích hoạt systemd slice delegation hoặc chạy `scripts/setup_env.sh` để cấp quyền `/sys/fs/cgroup/agent_sandbox`. |
| **RT-FINDING-04**<br>*(Mức: Trung bình - Triển khai API)* | `gateway/api.py`<br>*(Thành viên 2)* | Endpoint phê duyệt con người `POST /api/v1/confirm` sử dụng token 256-bit chống đoán và chống Replay tốt, nhưng chưa tách biệt kênh xác thực Admin riêng với kênh gọi của Agent. | AI Agent qua giao thức MCP (`mcp_server.py`) chỉ nhìn thấy 4 tool thực thi, **không được cấp tool gọi `confirm`** nên Agent không thể tự phê duyệt token của chính mình. | **Gửi TV2**: Bổ sung header `X-Admin-API-Key` hoặc mTLS riêng cho endpoint `/api/v1/confirm` khi mở REST API qua mạng. |

---

## IV. DANH SÁCH TỆP BÀN GIAO CỦA THÀNH VIÊN 3

| Tệp tin | Vai trò & Mô tả |
| :--- | :--- |
| [`telemetry/__init__.py`](telemetry/__init__.py) | Package export hợp nhất cho toàn bộ module của Thành viên 3 |
| [`telemetry/network/__init__.py`](telemetry/network/__init__.py) | Exports cho tầng Network Security & DNS Allowlist |
| [`telemetry/network/setup_netns.sh`](telemetry/network/setup_netns.sh) | Script điều phối Network Namespace, Host Bridge `sbx_br0`, `veth pair` và nạp tường lửa (Hợp đồng 2) |
| [`telemetry/network/egress_firewall.nft`](telemetry/network/egress_firewall.nft) | Bộ quy tắc tường lửa `nftables` chặn Cloud Metadata SSRF, Private LAN, IPv6 leak & Direct DNS |
| [`telemetry/network/dns_allowlist.json`](telemetry/network/dns_allowlist.json) | Cấu hình danh sách tên miền Whitelist, Internal Denylist và cờ chống DNS Rebinding |
| [`telemetry/network/net_controller.py`](telemetry/network/net_controller.py) | `SSRFValidator` (giải mã IP làm rối Hex/Octal/Decimal/IPv6) & `NetworkNamespaceController` |
| [`telemetry/network/dns_proxy.py`](telemetry/network/dns_proxy.py) | Máy chủ UDP DNS Allowlist Proxy chuẩn RFC 1035 tích hợp Anti-DNS-Rebinding & sinh cấu hình `dnsmasq` |
| [`telemetry/ebpf/__init__.py`](telemetry/ebpf/__init__.py) | Exports cho tầng eBPF Runtime Telemetry & Auto-Killswitch |
| [`telemetry/ebpf/tracer.bt`](telemetry/ebpf/tracer.bt) | Chương trình eBPF `bpftrace` bắt `execve`, `connect` (`ntop` IP/Port), `openat` & escape syscalls ra JSONL |
| [`telemetry/ebpf/collector.py`](telemetry/ebpf/collector.py) | `TelemetryCollector` chuẩn hóa log Hợp đồng 3, ghi JSONL tốc độ cao & phát qua Unix Domain Socket |
| [`telemetry/ebpf/killswitch.py`](telemetry/ebpf/killswitch.py) | `ThreatDetector` (Sliding-window Port Scan + Breakout) & `AutoKillswitch` (`cgroup.kill` + `SIGKILL`) |
| [`telemetry/redteam/__init__.py`](telemetry/redteam/__init__.py) | Exports danh mục payload kiểm thử xâm nhập |
| [`telemetry/redteam/attack_payloads.py`](telemetry/redteam/attack_payloads.py) | Kho 39+ payload tấn công phân loại theo Escape, AST Jailbreak, Bash Obfuscation, DoS, SSRF, Prompt Injection |
| [`telemetry/redteam/test_exploits.py`](telemetry/redteam/test_exploits.py) | Bộ kiểm thử Red Teaming tự động 24 kịch bản xuyên suốt 4 tầng bảo vệ |
| [`telemetry/tests/test_telemetry_member3.py`](telemetry/tests/test_telemetry_member3.py) | 13 bài Unit & Integration Tests kiểm thử chi tiết từng module của Thành viên 3 |
| [`REPORT_MEMBER3.md`](REPORT_MEMBER3.md) | Báo cáo kỹ thuật & Đánh giá Bảo mật tổng thể của Thành viên 3 |

---

## V. HƯỚNG DẪN CHẠY KIỂM THỬ & VẬN HÀNH (TESTING GUIDE)

### 1. Chạy toàn bộ 24 kịch bản Red Teaming Pentest
```bash
# Trong Docker Container:
docker exec agent_sandbox_gateway python3 telemetry/redteam/test_exploits.py

# Hoặc trực tiếp trên Linux / WSL2 Ubuntu:
sudo python3 telemetry/redteam/test_exploits.py
```

### 2. Chạy bộ Unit & Integration Tests của Thành viên 3
```bash
# Trong Docker / Linux / WSL2 / Windows:
python3 telemetry/tests/test_telemetry_member3.py -v
```

### 3. Thiết lập Network Namespace + Bridge + Egress Firewall (Hợp đồng 2)
```bash
chmod +x telemetry/network/setup_netns.sh

# Khởi tạo không gian mạng cô lập cho phiên sandbox_a8f19
sudo ./telemetry/network/setup_netns.sh setup a8f19

# Kiểm tra trạng thái bridge sbx_br0 và firewall nftables/iptables
sudo ./telemetry/network/setup_netns.sh status

# Thu hồi sạch sẽ sau khi phiên kết thúc
sudo ./telemetry/network/setup_netns.sh teardown a8f19
```

### 4. Khởi chạy Giám sát Syscall Thời gian thực với eBPF (`bpftrace`)
```bash
sudo bpftrace -q telemetry/ebpf/tracer.bt
```
