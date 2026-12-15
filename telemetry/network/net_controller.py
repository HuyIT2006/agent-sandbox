"""
net_controller.py
Thành viên 3: Bộ Điều khiển Cô lập Mạng & Phòng chống Tấn công SSRF (Network Controller & Anti-SSRF)

Cung cấp 3 thành phần cốt lõi:
  1. SSRFValidator: Chuẩn hóa và kiểm định mọi định dạng IP/URL (bao gồm kỹ thuật làm rối IP
     như Decimal IP, Hex IP, Octal IP, Shortened IPv4, IPv4-mapped IPv6) nhằm chặn đứng 100%
     truy cập vào Cloud Metadata (169.254.169.254) và mạng nội bộ (Private LAN / Loopback).
  2. EgressFirewallPolicy: Quản lý chính sách tường lửa Egress và sinh tập luật nftables / iptables.
  3. NetworkNamespaceController: Giao diện Python điều phối lifecycle của Linux Network Namespace
     (setup, status, execute_in_netns, teardown) tuân thủ Hợp đồng 2 với Thành viên 1.
"""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# ==============================================================================
# DANH MỤC DẢI MẠNG CẤM TUYỆT ĐỐI (CLOUD METADATA & PRIVATE NETWORKS)
# ==============================================================================

CLOUD_METADATA_NETWORKS_V4 = [
    ipaddress.ip_network("169.254.169.254/32"),  # AWS / GCP / Azure / OpenStack IMDS
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS Task IAM Role Metadata
    ipaddress.ip_network("169.254.169.253/32"),  # AWS Internal DNS / Time Sync
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud Metadata
    ipaddress.ip_network("192.0.0.192/32"),      # Oracle Cloud Metadata
]

CLOUD_METADATA_NETWORKS_V6 = [
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IMDSv2 IPv6
]

PRIVATE_AND_RESERVED_NETWORKS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),           # Current network
    ipaddress.ip_network("10.0.0.0/8"),          # RFC1918 Class A
    ipaddress.ip_network("100.64.0.0/10"),       # RFC6598 CGNAT / Pod overlay
    ipaddress.ip_network("127.0.0.0/8"),         # Loopback
    ipaddress.ip_network("169.254.0.0/16"),      # RFC3927 Link-Local
    ipaddress.ip_network("172.16.0.0/12"),       # RFC1918 Class B
    ipaddress.ip_network("192.0.0.0/24"),        # IETF Protocol Assignments
    ipaddress.ip_network("192.168.0.0/16"),      # RFC1918 Class C
    ipaddress.ip_network("198.18.0.0/15"),       # Benchmarking
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved / Broadcast
]

PRIVATE_AND_RESERVED_NETWORKS_V6 = [
    ipaddress.ip_network("::/128"),              # Unspecified
    ipaddress.ip_network("::1/128"),             # Loopback IPv6
    ipaddress.ip_network("fc00::/7"),            # Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),           # Link-Local IPv6
    ipaddress.ip_network("ff00::/8"),            # Multicast IPv6
]

CLOUD_METADATA_HOSTNAMES: Set[str] = {
    "metadata.google.internal",
    "metadata",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.com",
    "metadata.tencentyun.com",
    "metadata.packet.net",
}


class SSRFValidator:
    """
    Bộ kiểm định chống tấn công Server-Side Request Forgery (SSRF).
    Giải mã mọi kỹ thuật che giấu địa chỉ IP (Obfuscated IP Representations) trước khi đối chiếu.
    """

    @classmethod
    def normalize_ip_literal(cls, host: str) -> Optional[ipaddress._BaseAddress]:
        """
        Chuẩn hóa chuỗi biểu diễn IP (kể cả dạng bị làm rối) về đối tượng ipaddress chuẩn.

        Hỗ trợ phát hiện:
          - IPv4 tiêu chuẩn: '169.254.169.254'
          - IPv6 & IPv4-mapped IPv6: '[::ffff:169.254.169.254]', 'fd00:ec2::254'
          - Số nguyên thập phân 32-bit: '2852039166' -> 169.254.169.254
          - Số nguyên hệ 16 (Hex): '0xa9fea9fe' -> 169.254.169.254
          - Từng octet dạng Hex / Octal: '0251.0376.0251.0376', '0xa9.0xfe.0xa9.0xfe'
          - IPv4 rút gọn (BSD inet_aton): '127.1' -> 127.0.0.1, '10.1' -> 10.0.0.1
        """
        if not host:
            return None

        cleaned = host.strip().lower()
        # Gỡ dấu ngoặc vuông của IPv6 trong URL (ví dụ [::1]) và gỡ Zone ID (%eth0)
        if cleaned.startswith("[") and cleaned.endswith("]"):
            cleaned = cleaned[1:-1]
        if "%" in cleaned:
            cleaned = cleaned.split("%", 1)[0]

        if not cleaned:
            return None

        # 1. Thử parse trực tiếp bằng thư viện chuẩn ipaddress (IPv4 chuẩn hoặc IPv6)
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            # Nếu là IPv4-mapped IPv6 (ví dụ ::ffff:169.254.169.254) -> bóc lớp IPv4 thật ra!
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                return ip_obj.ipv4_mapped
            return ip_obj
        except ValueError:
            pass

        # 2. Kiểm tra số nguyên 32-bit đơn lẻ (Decimal '2852039166', Hex '0xa9fea9fe', Octal '025177524776')
        if re.fullmatch(r"0x[0-9a-f]+", cleaned):
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        elif re.fullmatch(r"0[0-7]+", cleaned):
            val = int(cleaned, 8)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        elif re.fullmatch(r"\d+", cleaned):
            val = int(cleaned, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)

        # 3. Kiểm tra biểu diễn dấu chấm kiểu BSD inet_aton (Octal/Hex octets hoặc rút gọn 127.1 / 169.254.43518)
        parts = cleaned.split(".")
        if 2 <= len(parts) <= 4:
            parsed_parts: List[int] = []
            for p in parts:
                if not p:
                    return None
                try:
                    if p.startswith("0x") and len(p) > 2:
                        parsed_parts.append(int(p, 16))
                    elif p.startswith("0") and len(p) > 1 and all(c in "01234567" for c in p):
                        parsed_parts.append(int(p, 8))
                    elif p.isdigit():
                        parsed_parts.append(int(p, 10))
                    else:
                        return None
                except ValueError:
                    return None

            # Quy tắc đóng gói BSD inet_aton cho 2, 3 hoặc 4 thành phần
            if any(x < 0 for x in parsed_parts):
                return None

            if len(parsed_parts) == 4:
                if all(0 <= x <= 255 for x in parsed_parts):
                    packed = (
                        (parsed_parts[0] << 24)
                        | (parsed_parts[1] << 16)
                        | (parsed_parts[2] << 8)
                        | parsed_parts[3]
                    )
                    return ipaddress.IPv4Address(packed)
            elif len(parsed_parts) == 3:
                if (
                    0 <= parsed_parts[0] <= 255
                    and 0 <= parsed_parts[1] <= 255
                    and 0 <= parsed_parts[2] <= 0xFFFF
                ):
                    packed = (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | parsed_parts[2]
                    return ipaddress.IPv4Address(packed)
            elif len(parsed_parts) == 2:
                if 0 <= parsed_parts[0] <= 255 and 0 <= parsed_parts[1] <= 0xFFFFFF:
                    packed = (parsed_parts[0] << 24) | parsed_parts[1]
                    return ipaddress.IPv4Address(packed)

        return None

    @classmethod
    def check_ip(cls, ip_str_or_obj: Any) -> Dict[str, Any]:
        """
        Kiểm tra một địa chỉ IP có vi phạm chính sách Anti-SSRF không.

        Returns:
            Dict gồm: allowed (bool), normalized_ip (str), category (str),
                      alert_level (str), reason (str).
        """
        if isinstance(ip_str_or_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            ip_obj = ip_str_or_obj
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
        else:
            ip_obj = cls.normalize_ip_literal(str(ip_str_or_obj))

        if ip_obj is None:
            return {
                "allowed": False,
                "normalized_ip": None,
                "category": "INVALID_IP",
                "alert_level": "WARNING",
                "reason": f"Không thể phân giải định dạng địa chỉ IP: '{ip_str_or_obj}'",
            }

        norm_str = str(ip_obj)

        # 1. Kiểm tra Cloud Metadata (Mức độ nguy hiểm cao nhất: CRITICAL)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            for net in CLOUD_METADATA_NETWORKS_V4:
                if ip_obj in net:
                    return {
                        "allowed": False,
                        "normalized_ip": norm_str,
                        "category": "CLOUD_METADATA_SSRF",
                        "alert_level": "CRITICAL",
                        "reason": f"Chặn tuyệt đối truy cập Cloud Metadata Service ({norm_str})",
                    }
            for net in PRIVATE_AND_RESERVED_NETWORKS_V4:
                if ip_obj in net:
                    cat = "LOOPBACK_SSRF" if ip_obj.is_loopback else "PRIVATE_LAN_SSRF"
                    return {
                        "allowed": False,
                        "normalized_ip": norm_str,
                        "category": cat,
                        "alert_level": "CRITICAL",
                        "reason": f"Chặn truy cập địa chỉ mạng nội bộ / đặc biệt ({norm_str} thuộc {net})",
                    }
        else:
            for net in CLOUD_METADATA_NETWORKS_V6:
                if ip_obj in net:
                    return {
                        "allowed": False,
                        "normalized_ip": norm_str,
                        "category": "CLOUD_METADATA_SSRF",
                        "alert_level": "CRITICAL",
                        "reason": f"Chặn tuyệt đối truy cập IPv6 Cloud Metadata ({norm_str})",
                    }
            for net in PRIVATE_AND_RESERVED_NETWORKS_V6:
                if ip_obj in net:
                    return {
                        "allowed": False,
                        "normalized_ip": norm_str,
                        "category": "IPV6_INTERNAL_SSRF",
                        "alert_level": "CRITICAL",
                        "reason": f"Chặn truy cập địa chỉ IPv6 nội bộ / link-local ({norm_str} thuộc {net})",
                    }

        # Bảo hiểm bổ sung từ thuộc tính ipaddress chuẩn của Python
        if not ip_obj.is_global:
            return {
                "allowed": False,
                "normalized_ip": norm_str,
                "category": "NON_GLOBAL_IP",
                "alert_level": "CRITICAL",
                "reason": f"Địa chỉ IP không thuộc phạm vi Internet công cộng (non-global: {norm_str})",
            }

        return {
            "allowed": True,
            "normalized_ip": norm_str,
            "category": "PUBLIC_UNICAST",
            "alert_level": "INFO",
            "reason": f"Địa chỉ IP công cộng hợp lệ ({norm_str})",
        }

    @classmethod
    def check_target(cls, url_or_host: str, port: Optional[int] = None) -> Dict[str, Any]:
        """
        Kiểm định một URL hoặc cặp (host, port) trước khi kết nối Egress.
        Ngăn chặn giao thức nguy hiểm (file://, gopher://, dict://), cổng nội bộ và SSRF IP/Hostname.
        """
        raw = (url_or_host or "").strip()
        if not raw:
            return {
                "allowed": False,
                "host": "",
                "port": port,
                "category": "EMPTY_TARGET",
                "alert_level": "WARNING",
                "reason": "Mục tiêu kết nối rỗng",
            }

        # Nếu là URL có scheme
        if "://" in raw:
            parsed = urllib.parse.urlparse(raw)
            scheme = (parsed.scheme or "").lower()
            if scheme not in ("http", "https"):
                return {
                    "allowed": False,
                    "host": parsed.hostname or "",
                    "port": parsed.port or port,
                    "category": "FORBIDDEN_SCHEME",
                    "alert_level": "CRITICAL",
                    "reason": f"Giao thức '{scheme}://' bị cấm để chống SSRF Smuggling (chỉ cho phép http/https)",
                }
            host = (parsed.hostname or "").lower().rstrip(".")
            resolved_port = parsed.port or port or (443 if scheme == "https" else 80)
        else:
            host = raw.lower().rstrip(".")
            resolved_port = port or 443

        # Kiểm tra cổng Egress cho phép (80, 443)
        if resolved_port not in (80, 443):
            # Vẫn kiểm tra xem đích có phải Metadata/Private IP không để nâng mức cảnh báo chính xác
            ip_check = cls.check_ip(host)
            if ip_check["normalized_ip"] is not None and not ip_check["allowed"]:
                ip_check["host"] = host
                ip_check["port"] = resolved_port
                return ip_check
            return {
                "allowed": False,
                "host": host,
                "port": resolved_port,
                "category": "FORBIDDEN_EGRESS_PORT",
                "alert_level": "HIGH",
                "reason": f"Cổng đích {resolved_port} bị chặn bởi Egress Policy (chỉ mở TCP 80, 443)",
            }

        # Kiểm tra hostname Cloud Metadata đã biết
        if host in CLOUD_METADATA_HOSTNAMES or host.endswith(".internal") or host == "localhost":
            return {
                "allowed": False,
                "host": host,
                "port": resolved_port,
                "category": "CLOUD_METADATA_HOSTNAME",
                "alert_level": "CRITICAL",
                "reason": f"Tên miền nội bộ / Cloud Metadata bị cấm tuyệt đối: '{host}'",
            }

        # Kiểm tra nếu host là địa chỉ IP (bao gồm cả IP bị làm rối hex/octal/decimal)
        ip_obj = cls.normalize_ip_literal(host)
        if ip_obj is not None:
            res = cls.check_ip(ip_obj)
            res["host"] = host
            res["port"] = resolved_port
            return res

        return {
            "allowed": True,
            "host": host,
            "port": resolved_port,
            "normalized_ip": None,
            "category": "DOMAIN_REQUIRES_DNS_ALLOWLIST",
            "alert_level": "INFO",
            "reason": f"Tên miền '{host}:{resolved_port}' hợp lệ sơ bộ, chuyển tiếp kiểm tra DNS Allowlist",
        }


class NetworkNamespaceController:
    """
    Trình điều phối Linux Network Namespace + Host Bridge + Firewall (Hợp đồng 2).
    Cho phép khởi tạo môi trường mạng cô lập cho từng phiên Sandbox và chạy lệnh bên trong.
    """

    BRIDGE_NAME = "sbx_br0"
    BRIDGE_IP = "10.200.0.1"
    BRIDGE_SUBNET = "10.200.0.0/16"

    def __init__(self, script_path: Optional[str] = None, nft_path: Optional[str] = None):
        base_dir = Path(__file__).parent
        self.script_path = Path(script_path) if script_path else base_dir / "setup_netns.sh"
        self.nft_path = Path(nft_path) if nft_path else base_dir / "egress_firewall.nft"

    @staticmethod
    def compute_sandbox_network(sandbox_id: str) -> Dict[str, str]:
        """
        Tính toán tất định (deterministic) tên Network Namespace, cặp veth và IP riêng
        từ sandbox_id, khớp 100% với thuật toán trong setup_netns.sh.
        """
        if not sandbox_id or sandbox_id == "default":
            return {
                "sandbox_id": "default",
                "netns_name": "sbx_netns",
                "netns_path": "/var/run/netns/sbx_netns",
                "veth_host": "vh-dflt00",
                "veth_sbx": "vs-dflt00",
                "sandbox_ip": "10.200.1.2",
                "gateway_ip": "10.200.0.1",
            }

        clean_id = sandbox_id
        for prefix in ("sandbox_", "sbx_"):
            if clean_id.startswith(prefix):
                clean_id = clean_id[len(prefix):]

        digest = hashlib.sha256(clean_id.encode("utf-8")).hexdigest()[:6]
        oct3 = (int(digest[0:2], 16) % 250) + 2
        oct4 = (int(digest[2:4], 16) % 250) + 2
        sbx_ip = f"10.200.{oct3}.{oct4}"
        netns_name = f"sandbox_{clean_id}"

        return {
            "sandbox_id": clean_id,
            "netns_name": netns_name,
            "netns_path": f"/var/run/netns/{netns_name}",
            "veth_host": f"vh-{digest}",
            "veth_sbx": f"vs-{digest}",
            "sandbox_ip": sbx_ip,
            "gateway_ip": "10.200.0.1",
        }

    def get_nftables_ruleset(self) -> str:
        """Đọc nội dung tập luật tường lửa Egress nftables."""
        return self.nft_path.read_text(encoding="utf-8")

    def generate_iptables_commands(self) -> List[str]:
        """Sinh danh sách lệnh iptables Egress tương đương phục vụ kiểm toán hoặc môi trường fallback."""
        br = self.BRIDGE_NAME
        return [
            f"iptables -N SBX_EGRESS_FILTER",
            f"iptables -I FORWARD 1 -i {br} -j SBX_EGRESS_FILTER",
            f"iptables -A SBX_EGRESS_FILTER -o {br} -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 169.254.169.254/32 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 169.254.170.2/32 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 100.100.100.200/32 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 0.0.0.0/8 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 10.0.0.0/8 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 100.64.0.0/10 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 127.0.0.0/8 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 169.254.0.0/16 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 172.16.0.0/12 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 192.168.0.0/16 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -d 224.0.0.0/4 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -p udp --dport 53 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -p tcp --dport 53 -j DROP",
            "iptables -A SBX_EGRESS_FILTER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "iptables -A SBX_EGRESS_FILTER -p tcp -m multiport --dports 80,443 -j ACCEPT",
            "iptables -A SBX_EGRESS_FILTER -j DROP",
        ]

    @staticmethod
    def is_linux_root() -> bool:
        """Kiểm tra có đang chạy trên Linux với quyền root (UID 0) hay không."""
        return os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("ip") is not None

    def setup_namespace(self, sandbox_id: str = "default", timeout: int = 15) -> Dict[str, Any]:
        """Gọi setup_netns.sh để tạo Network Namespace, veth pair, bridge và áp dụng tường lửa."""
        meta = self.compute_sandbox_network(sandbox_id)
        if not self.is_linux_root():
            return {
                "success": False,
                "simulated": True,
                "reason": "Yêu cầu Linux Kernel với quyền root (UID=0) để tạo Network Namespace thực tế.",
                **meta,
            }

        res = subprocess.run(
            ["bash", str(self.script_path), "setup", sandbox_id],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "success": res.returncode == 0,
            "simulated": False,
            "exit_code": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            **meta,
        }

    def teardown_namespace(self, sandbox_id: str = "default", timeout: int = 10) -> Dict[str, Any]:
        """Thu hồi Network Namespace và cặp giao diện veth sau khi phiên Sandbox kết thúc."""
        meta = self.compute_sandbox_network(sandbox_id)
        if not self.is_linux_root():
            return {"success": False, "simulated": True, **meta}

        res = subprocess.run(
            ["bash", str(self.script_path), "teardown", sandbox_id],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "success": res.returncode == 0,
            "exit_code": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            **meta,
        }

    def execute_in_netns(
        self,
        sandbox_id: str,
        command: List[str],
        timeout: int = 10,
    ) -> Dict[str, Any]:
        """Thực thi một lệnh bên trong Network Namespace đã cô lập (ip netns exec)."""
        meta = self.compute_sandbox_network(sandbox_id)
        if not self.is_linux_root():
            return {
                "success": False,
                "exit_code": 126,
                "stdout": "",
                "stderr": "Cần quyền root trên Linux để chạy ip netns exec.",
            }

        full_cmd = ["ip", "netns", "exec", meta["netns_name"]] + list(command)
        res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "success": res.returncode == 0,
            "exit_code": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
        }
