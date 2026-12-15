"""
dns_proxy.py
Thành viên 3: DNS Allowlist Proxy & Phòng chống Tấn công DNS Rebinding (RFC 1035 Wire-Format)

Tính năng bảo mật chính:
  1. Kiểm duyệt tên miền theo chính sách Whitelist (Default-Deny): chỉ những domain nằm trong
     `dns_allowlist.json` (hoặc khớp wildcard được phép như `*.pypi.org`) mới được phân giải.
  2. Chặn tức thì các tên miền nội bộ / Cloud Metadata (`metadata.google.internal`, `*.internal`, `*.local`).
  3. Chống DNS Rebinding Attack: Phân tích trực tiếp các bản ghi A (IPv4) và AAAA (IPv6) trong gói tin
     phản hồi từ Upstream DNS. Nếu domain bên ngoài trỏ về IP nội bộ hoặc `169.254.169.254`,
     Proxy lập tức hủy kết quả, trả mã lỗi DNS `REFUSED (RCODE=5)` và phát cảnh báo CRITICAL.
  4. Sinh tệp cấu hình `dnsmasq` tương đương nếu triển khai qua daemon hệ thống.
"""

import fnmatch
import ipaddress
import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from telemetry.network.net_controller import SSRFValidator

# Hằng số giao thức DNS (RFC 1035)
DNS_QR_RESPONSE = 0x8000
DNS_RCODE_NOERROR = 0
DNS_RCODE_FORMERR = 1
DNS_RCODE_SERVFAIL = 2
DNS_RCODE_NXDOMAIN = 3
DNS_RCODE_REFUSED = 5

DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_AAAA = 28


class DNSAllowlistPolicy:
    """Quản lý tập luật cho phép/từ chối phân giải tên miền và chống DNS Rebinding."""

    def __init__(self, config_path: Optional[str] = None):
        default_path = Path(__file__).parent / "dns_allowlist.json"
        self.config_path = Path(config_path) if config_path else default_path
        self.allowed_domains: Set[str] = set()
        self.allowed_wildcards: List[str] = []
        self.blocked_domains: Set[str] = set()
        self.blocked_suffixes: List[str] = []
        self.upstream_resolvers: List[str] = ["1.1.1.1", "8.8.8.8"]
        self.listen_host: str = "10.200.0.1"
        self.listen_port: int = 5353
        self.anti_dns_rebinding: bool = True

        if self.config_path.exists():
            self.load_from_file(self.config_path)

    def load_from_file(self, filepath: Path):
        data = json.loads(filepath.read_text(encoding="utf-8"))
        self.allowed_domains = {d.strip().lower().rstrip(".") for d in data.get("allowed_domains", [])}
        self.allowed_wildcards = [w.strip().lower().rstrip(".") for w in data.get("allowed_wildcards", [])]
        self.blocked_domains = {d.strip().lower().rstrip(".") for d in data.get("blocked_domains", [])}
        self.blocked_suffixes = [s.strip().lower().rstrip(".") for s in data.get("blocked_suffixes", [])]
        self.upstream_resolvers = data.get("upstream_resolvers", ["1.1.1.1", "8.8.8.8"])
        self.listen_host = data.get("listen_host", "10.200.0.1")
        self.listen_port = int(data.get("listen_port", 5353))
        self.anti_dns_rebinding = bool(data.get("anti_dns_rebinding", True))

    def add_allowed_domain(self, domain: str):
        clean = domain.strip().lower().rstrip(".")
        if clean.startswith("*."):
            if clean not in self.allowed_wildcards:
                self.allowed_wildcards.append(clean)
        elif clean:
            self.allowed_domains.add(clean)

    def evaluate_domain(self, qname: str) -> Dict[str, Any]:
        """
        Đánh giá tên miền truy vấn:
          1. Blocked domains / Blocked suffixes -> BLOCK (CRITICAL/HIGH)
          2. Exact match trong allowed_domains -> ALLOW
          3. Wildcard subdomain match trong allowed_wildcards -> ALLOW
          4. Mặc định (Default-Deny) -> BLOCK (WARNING/HIGH)
        """
        domain = (qname or "").strip().lower().rstrip(".")
        if not domain:
            return {
                "allowed": False,
                "domain": "",
                "reason": "Truy vấn DNS rỗng",
                "alert_level": "WARNING",
                "action": "BLOCKED_BY_DNS_POLICY",
            }

        # 1. Denylist ưu tiên tuyệt đối (chống subdomain spoofing nội bộ)
        if domain in self.blocked_domains:
            return {
                "allowed": False,
                "domain": domain,
                "reason": f"Tên miền nằm trong danh sách cấm nội bộ/Metadata: '{domain}'",
                "alert_level": "CRITICAL",
                "action": "BLOCKED_BY_DNS_POLICY",
            }

        for suffix in self.blocked_suffixes:
            if domain == suffix.lstrip(".") or domain.endswith(suffix):
                return {
                    "allowed": False,
                    "domain": domain,
                    "reason": f"Tên miền thuộc hậu tố mạng nội bộ bị cấm ('{suffix}'): '{domain}'",
                    "alert_level": "CRITICAL",
                    "action": "BLOCKED_BY_DNS_POLICY",
                }

        # Nếu kẻ tấn công gửi IP literal giả làm truy vấn DNS
        if SSRFValidator.normalize_ip_literal(domain) is not None:
            ip_check = SSRFValidator.check_ip(domain)
            if not ip_check["allowed"]:
                return {
                    "allowed": False,
                    "domain": domain,
                    "reason": f"Truy vấn DNS chứa IP nội bộ/SSRF: {ip_check['reason']}",
                    "alert_level": "CRITICAL",
                    "action": "BLOCKED_BY_DNS_POLICY",
                }

        # 2. Kiểm tra Exact Allowlist
        if domain in self.allowed_domains:
            return {
                "allowed": True,
                "domain": domain,
                "reason": f"Tên miền '{domain}' nằm trong DNS Allowlist",
                "alert_level": "INFO",
                "action": "ALLOWED_BY_DNS_POLICY",
            }

        # 3. Kiểm tra Wildcard Subdomain (ví dụ '*.pypi.org' khớp 'files.pypi.org' và 'pypi.org')
        for pattern in self.allowed_wildcards:
            base = pattern[2:] if pattern.startswith("*.") else pattern
            if domain == base or domain.endswith("." + base) or fnmatch.fnmatch(domain, pattern):
                return {
                    "allowed": True,
                    "domain": domain,
                    "reason": f"Tên miền '{domain}' khớp mẫu wildcard cho phép '{pattern}'",
                    "alert_level": "INFO",
                    "action": "ALLOWED_BY_DNS_POLICY",
                }

        # 4. Default-Deny
        return {
            "allowed": False,
            "domain": domain,
            "reason": f"Tên miền '{domain}' không nằm trong DNS Allowlist (Default-Deny)",
            "alert_level": "HIGH",
            "action": "BLOCKED_BY_DNS_POLICY",
        }

    def validate_resolved_ips(self, domain: str, resolved_ips: List[str]) -> Dict[str, Any]:
        """
        Kiểm tra chống tấn công DNS Rebinding trên danh sách IP phân giải được.
        Nếu bất kỳ IP nào rơi vào dải Cloud Metadata hoặc Private LAN -> chặn toàn bộ phản hồi!
        """
        if not self.anti_dns_rebinding:
            return {"allowed": True, "domain": domain, "ips": resolved_ips}

        for ip_str in resolved_ips:
            verdict = SSRFValidator.check_ip(ip_str)
            if not verdict["allowed"]:
                return {
                    "allowed": False,
                    "domain": domain,
                    "malicious_ip": verdict["normalized_ip"] or ip_str,
                    "category": "DNS_REBINDING_SSRF",
                    "alert_level": "CRITICAL",
                    "action": "BLOCKED_DNS_REBINDING",
                    "reason": (
                        f"Phát hiện tấn công DNS Rebinding! Tên miền '{domain}' phân giải ra "
                        f"địa chỉ cấm {verdict['normalized_ip'] or ip_str} ({verdict['category']})"
                    ),
                }

        return {
            "allowed": True,
            "domain": domain,
            "ips": resolved_ips,
            "alert_level": "INFO",
            "action": "ALLOWED_DNS_RESPONSE",
            "reason": "Tất cả bản ghi IP phản hồi đều là Public Unicast an toàn",
        }

    def generate_dnsmasq_conf(self) -> str:
        """Sinh cấu hình dnsmasq tương đương phục vụ triển khai container/host."""
        lines = [
            "# Auto-generated dnsmasq Allowlist Configuration (Thành viên 3)",
            "no-resolv",
            "no-hosts",
            "bogus-priv",
            "stop-dns-rebind",
            "rebind-localhost-ok=no",
            f"listen-address={self.listen_host}",
            f"port={self.listen_port}",
            "# Default-Deny: Trả NXDOMAIN cho mọi tên miền không nằm trong danh sách",
            "address=/#/",
        ]
        upstream = self.upstream_resolvers[0] if self.upstream_resolvers else "1.1.1.1"
        for dom in sorted(self.allowed_domains):
            lines.append(f"server=/{dom}/{upstream}")
        for wc in sorted(self.allowed_wildcards):
            base = wc[2:] if wc.startswith("*.") else wc
            lines.append(f"server=/{base}/{upstream}")
        return "\n".join(lines) + "\n"


# ==============================================================================
# BỘ PHÂN TÍCH GÓI TIN DNS WIRE-FORMAT (RFC 1035)
# ==============================================================================

def decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Giải mã QNAME/NAME trong gói tin DNS (hỗ trợ cả DNS pointer compression 0xC0)."""
    labels: List[str] = []
    jumped = False
    orig_next_offset = offset
    visited_offsets: Set[int] = set()

    while True:
        if offset >= len(packet):
            raise ValueError("Gói tin DNS bị cắt cụt khi đang đọc tên miền")
        if offset in visited_offsets:
            raise ValueError("Phát hiện vòng lặp nén con trỏ DNS độc hại (DNS Compression Loop)")
        visited_offsets.add(offset)

        length = packet[offset]
        if length == 0:
            offset += 1
            if not jumped:
                orig_next_offset = offset
            break

        # Kiểm tra con trỏ nén DNS (2 bit cao là 11 -> 0xC0)
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Con trỏ nén DNS thiếu byte thứ hai")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_next_offset = offset + 2
                jumped = True
            offset = pointer
            continue

        offset += 1
        if offset + length > len(packet):
            raise ValueError("Độ dài nhãn DNS vượt quá kích thước gói tin")
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
        if not jumped:
            orig_next_offset = offset

    return ".".join(labels), orig_next_offset


def encode_dns_name(domain: str) -> bytes:
    """Mã hóa chuỗi tên miền thành định dạng nhãn DNS RFC 1035."""
    clean = domain.strip().rstrip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for label in clean.split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def build_dns_query(domain: str, qtype: int = DNS_TYPE_A, txid: int = 0x1234) -> bytes:
    """Tạo gói tin DNS Query chuẩn phục vụ kiểm thử và truy vấn."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD=1, QDCOUNT=1
    question = encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + question


def build_dns_error_response(query_packet: bytes, rcode: int = DNS_RCODE_REFUSED) -> bytes:
    """Tạo gói tin DNS trả về mã từ chối (REFUSED / NXDOMAIN) giữ nguyên Transaction ID & Question."""
    if len(query_packet) < 12:
        return b""
    txid, req_flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query_packet[:12])
    rd_bit = req_flags & 0x0100
    resp_flags = DNS_QR_RESPONSE | rd_bit | 0x0080 | (rcode & 0x000F)

    # Giữ nguyên phần Question đầu tiên nếu hợp lệ
    question_slice = b""
    if qdcount >= 1:
        try:
            _, q_end = decode_dns_name(query_packet, 12)
            if q_end + 4 <= len(query_packet):
                question_slice = query_packet[12 : q_end + 4]
                qdcount = 1
            else:
                qdcount = 0
        except ValueError:
            qdcount = 0

    header = struct.pack("!HHHHHH", txid, resp_flags, qdcount, 0, 0, 0)
    return header + question_slice


def build_dns_a_response(query_packet: bytes, ipv4_str: str, ttl: int = 60) -> bytes:
    """Tạo gói tin DNS Response chứa 1 bản ghi A (IPv4) phục vụ local resolver / kiểm thử."""
    txid, req_flags, _, _, _, _ = struct.unpack("!HHHHHH", query_packet[:12])
    _, q_end = decode_dns_name(query_packet, 12)
    question = query_packet[12 : q_end + 4]
    resp_flags = DNS_QR_RESPONSE | (req_flags & 0x0100) | 0x0080 | DNS_RCODE_NOERROR
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
    rdata = socket.inet_aton(ipv4_str)
    # Pointer 0xC00C trỏ về QNAME ở byte 12
    answer = struct.pack("!HHHLH", 0xC00C, DNS_TYPE_A, 1, ttl, 4) + rdata
    return header + question + answer


def parse_dns_question(packet: bytes) -> Tuple[int, str, int]:
    """Trích xuất (txid, qname, qtype) từ gói tin DNS Query."""
    if len(packet) < 12:
        raise ValueError("Gói tin DNS nhỏ hơn kích thước Header 12 bytes")
    txid, _, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("Gói tin DNS không chứa mục Question nào")
    qname, offset = decode_dns_name(packet, 12)
    if offset + 4 > len(packet):
        raise ValueError("Gói tin DNS thiếu trường QTYPE/QCLASS")
    qtype, _ = struct.unpack("!HH", packet[offset : offset + 4])
    return txid, qname, qtype


def extract_answer_ips(response_packet: bytes) -> List[str]:
    """Trích xuất toàn bộ địa chỉ IPv4 (A) và IPv6 (AAAA) trong phần Answer của gói tin DNS."""
    if len(response_packet) < 12:
        return []
    _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", response_packet[:12])
    offset = 12

    for _ in range(qdcount):
        _, offset = decode_dns_name(response_packet, offset)
        offset += 4

    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(response_packet):
            break
        _, offset = decode_dns_name(response_packet, offset)
        if offset + 10 > len(response_packet):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", response_packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(response_packet):
            break
        rdata = response_packet[offset : offset + rdlength]
        offset += rdlength

        if rtype == DNS_TYPE_A and rdlength == 4:
            ips.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == DNS_TYPE_AAAA and rdlength == 16:
            ips.append(str(ipaddress.IPv6Address(rdata)))

    return ips


class DNSAllowlistProxy:
    """
    Máy chủ UDP DNS Proxy kiểm duyệt Allowlist & chống DNS Rebinding theo thời gian thực.
    Có thể tích hợp callback `on_security_event` để đẩy trực tiếp cảnh báo sang TelemetryCollector.
    """

    def __init__(
        self,
        policy: Optional[DNSAllowlistPolicy] = None,
        listen_host: Optional[str] = None,
        listen_port: Optional[int] = None,
        upstream_resolver: Optional[Tuple[str, int]] = None,
        on_security_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.policy = policy or DNSAllowlistPolicy()
        self.listen_host = listen_host or self.policy.listen_host
        self.listen_port = listen_port if listen_port is not None else self.policy.listen_port
        default_up = self.policy.upstream_resolvers[0] if self.policy.upstream_resolvers else "1.1.1.1"
        self.upstream_resolver = upstream_resolver or (default_up, 53)
        self.on_security_event = on_security_event

        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.bound_port: int = self.listen_port

    def _emit_event(self, event: Dict[str, Any]):
        if self.on_security_event:
            try:
                self.on_security_event(event)
            except Exception:
                pass

    def handle_raw_query(
        self,
        query_packet: bytes,
        client_addr: Tuple[str, int] = ("10.200.1.2", 0),
        upstream_forwarder: Optional[Callable[[bytes], bytes]] = None,
    ) -> bytes:
        """
        Xử lý một gói tin DNS Query thô và trả về gói tin DNS Response đã kiểm duyệt.
        Tách biệt logic xử lý gói tin để vừa phục vụ UDP Server thực tế vừa test tốc độ cao.
        """
        try:
            _, qname, qtype = parse_dns_question(query_packet)
        except ValueError as exc:
            self._emit_event({
                "syscall": "dns_query",
                "client_ip": client_addr[0],
                "action": "MALFORMED_DNS_PACKET",
                "alert_level": "WARNING",
                "details": str(exc),
            })
            return build_dns_error_response(query_packet, DNS_RCODE_FORMERR)

        # Bước 1: Kiểm duyệt tên miền theo Allowlist
        verdict = self.policy.evaluate_domain(qname)
        if not verdict["allowed"]:
            self._emit_event({
                "syscall": "dns_query",
                "client_ip": client_addr[0],
                "domain": verdict["domain"],
                "qtype": qtype,
                "action": verdict["action"],
                "alert_level": verdict["alert_level"],
                "details": verdict["reason"],
            })
            return build_dns_error_response(query_packet, DNS_RCODE_REFUSED)

        # Bước 2: Chuyển tiếp truy vấn lên Upstream DNS
        try:
            if upstream_forwarder is not None:
                upstream_resp = upstream_forwarder(query_packet)
            else:
                upstream_resp = self._forward_udp(query_packet)
        except Exception as exc:
            return build_dns_error_response(query_packet, DNS_RCODE_SERVFAIL)

        # Bước 3: Kiểm tra chống DNS Rebinding trên các bản ghi IP trả về
        resolved_ips = extract_answer_ips(upstream_resp)
        rebind_check = self.policy.validate_resolved_ips(verdict["domain"], resolved_ips)
        if not rebind_check["allowed"]:
            self._emit_event({
                "syscall": "dns_response_inspect",
                "client_ip": client_addr[0],
                "domain": verdict["domain"],
                "target_ip": rebind_check.get("malicious_ip"),
                "action": rebind_check["action"],
                "alert_level": rebind_check["alert_level"],
                "details": rebind_check["reason"],
            })
            return build_dns_error_response(query_packet, DNS_RCODE_REFUSED)

        self._emit_event({
            "syscall": "dns_query",
            "client_ip": client_addr[0],
            "domain": verdict["domain"],
            "resolved_ips": resolved_ips,
            "action": "ALLOWED_BY_DNS_PROXY",
            "alert_level": "INFO",
            "details": verdict["reason"],
        })
        return upstream_resp

    def _forward_udp(self, query_packet: bytes, timeout: float = 2.5) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.settimeout(timeout)
            up_sock.sendto(query_packet, self.upstream_resolver)
            resp, _ = up_sock.recvfrom(4096)
            return resp

    def start(self, upstream_forwarder: Optional[Callable[[bytes], bytes]] = None):
        """Khởi chạy UDP DNS Allowlist Proxy trên background thread."""
        if self._sock is not None:
            return
        self._stop_event.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.listen_host, self.listen_port))
        self.bound_port = self._sock.getsockname()[1]
        self._sock.settimeout(0.25)

        def _serve():
            while not self._stop_event.is_set():
                try:
                    data, addr = self._sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                resp = self.handle_raw_query(data, client_addr=addr, upstream_forwarder=upstream_forwarder)
                if resp:
                    try:
                        self._sock.sendto(resp, addr)
                    except OSError:
                        pass

        self._thread = threading.Thread(target=_serve, name="DNSAllowlistProxy", daemon=True)
        self._thread.start()

    def stop(self):
        """Dừng UDP DNS Proxy và giải phóng socket."""
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None
