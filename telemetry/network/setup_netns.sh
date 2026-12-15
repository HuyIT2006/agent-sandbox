#!/usr/bin/env bash
# ==============================================================================
# setup_netns.sh
# Thành viên 3: Network Namespace, Host Bridge & Egress Firewall Hook (Hợp đồng 2)
#
# Cách dùng:
#   sudo ./telemetry/network/setup_netns.sh                        # Khởi tạo netns mặc định (sbx_netns)
#   sudo ./telemetry/network/setup_netns.sh <sandbox_id>           # Hook Hợp đồng 2: tạo sandbox_<id>
#   sudo ./telemetry/network/setup_netns.sh setup <sandbox_id>     # Khởi tạo đầy đủ bridge + veth + firewall
#   sudo ./telemetry/network/setup_netns.sh teardown <sandbox_id>  # Dọn dẹp sạch netns & veth sau khi thoát
#   sudo ./telemetry/network/setup_netns.sh status [sandbox_id]    # Kiểm tra trạng thái mạng & tường lửa
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NFT_RULESET_FILE="${SCRIPT_DIR}/egress_firewall.nft"
REGISTRY_FILE="/tmp/agent_sandbox_netns_registry.json"

BRIDGE_NAME="sbx_br0"
BRIDGE_CIDR="10.200.0.1/16"
BRIDGE_IP="10.200.0.1"
DNS_PROXY_PORT="5353"

# Phân tích tham số đầu vào (Tương thích ngược không tham số & Hợp đồng 2)
ACTION="setup"
SANDBOX_ID="default"

if [ $# -eq 1 ]; then
    case "$1" in
        status|teardown|cleanup-all)
            ACTION="$1"
            ;;
        *)
            ACTION="setup"
            SANDBOX_ID="$1"
            ;;
    esac
elif [ $# -ge 2 ]; then
    ACTION="$1"
    SANDBOX_ID="$2"
fi

# Chuẩn hóa tên Network Namespace và tên giao diện veth (tối đa 15 ký tự của Linux IFNAMSIZ)
if [ "$SANDBOX_ID" = "default" ]; then
    NETNS_NAME="sbx_netns"
    SHORT_ID="dflt00"
    SBX_IP="10.200.1.2"
else
    # Loại bỏ tiền tố trùng lặp nếu caller truyền sẵn sandbox_xxx
    CLEAN_ID="${SANDBOX_ID#sandbox_}"
    CLEAN_ID="${CLEAN_ID#sbx_}"
    NETNS_NAME="sandbox_${CLEAN_ID}"
    # Băm ID thành 6 ký tự hex để đảm bảo tên veth <= 15 ký tự và cấp phát IP không xung đột
    HASH_HEX="$(printf '%s' "$CLEAN_ID" | sha256sum | cut -c1-6)"
    SHORT_ID="$HASH_HEX"
    OCTET_3=$(( (16#${HASH_HEX:0:2} % 250) + 2 ))
    OCTET_4=$(( (16#${HASH_HEX:2:2} % 250) + 2 ))
    SBX_IP="10.200.${OCTET_3}.${OCTET_4}"
fi

VETH_HOST="vh-${SHORT_ID}"
VETH_SBX="vs-${SHORT_ID}"
SBX_CIDR="${SBX_IP}/16"

check_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo "[!] Lỗi: Cần quyền root (sudo) để quản lý Network Namespace và Firewall." >&2
        exit 1
    fi
}

ensure_bridge() {
    if ! ip link show "$BRIDGE_NAME" >/dev/null 2>&1; then
        echo "[*] Khởi tạo Host Bridge cô lập: $BRIDGE_NAME ($BRIDGE_CIDR)..."
        ip link add name "$BRIDGE_NAME" type bridge
        ip addr add "$BRIDGE_CIDR" dev "$BRIDGE_NAME"
        ip link set "$BRIDGE_NAME" up
    else
        ip link set "$BRIDGE_NAME" up
        if ! ip addr show dev "$BRIDGE_NAME" | grep -q "$BRIDGE_IP"; then
            ip addr add "$BRIDGE_CIDR" dev "$BRIDGE_NAME" 2>/dev/null || true
        fi
    fi

    # Bật IPv4 forwarding có kiểm soát cho lưu lượng qua firewall
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
}

apply_firewall() {
    echo "[*] Áp dụng quy tắc tường lửa Egress chống SSRF & Private LAN..."

    # Ưu tiên 1: nftables (theo chuẩn thiết kế tại plan.md)
    if command -v nft >/dev/null 2>&1 && [ -f "$NFT_RULESET_FILE" ]; then
        if nft -f "$NFT_RULESET_FILE" 2>/dev/null; then
            echo "[+] Đã nạp thành công bộ quy tắc nftables (table inet agent_sandbox_fw)."
            # Thêm NAT Masquerade cho chiều ra Internet hợp lệ (80/443)
            nft add table ip agent_sandbox_nat 2>/dev/null || true
            nft 'add chain ip agent_sandbox_nat postrouting { type nat hook postrouting priority 100 ; }' 2>/dev/null || true
            nft 'add chain ip agent_sandbox_nat prerouting { type nat hook prerouting priority -100 ; }' 2>/dev/null || true
            nft flush chain ip agent_sandbox_nat postrouting 2>/dev/null || true
            nft flush chain ip agent_sandbox_nat prerouting 2>/dev/null || true
            nft add rule ip agent_sandbox_nat postrouting ip saddr 10.200.0.0/16 oifname != "$BRIDGE_NAME" masquerade 2>/dev/null || true
            # Chuyển hướng truy vấn DNS port 53 trên bridge sang DNS Allowlist Proxy port 5353
            nft add rule ip agent_sandbox_nat prerouting iifname "$BRIDGE_NAME" ip daddr "$BRIDGE_IP" udp dport 53 redirect to :"$DNS_PROXY_PORT" 2>/dev/null || true
            nft add rule ip agent_sandbox_nat prerouting iifname "$BRIDGE_NAME" ip daddr "$BRIDGE_IP" tcp dport 53 redirect to :"$DNS_PROXY_PORT" 2>/dev/null || true
            return 0
        fi
        echo "[!] Kernel không hỗ trợ đầy đủ nf_tables, chuyển sang chế độ fallback iptables..."
    fi

    # Ưu tiên 2: Fallback sang iptables nếu nft không khả dụng
    if command -v iptables >/dev/null 2>&1; then
        # Tạo chain chuyên biệt SBX_EGRESS_FILTER để quản lý sạch sẽ, không làm bẩn rule hệ thống
        iptables -N SBX_EGRESS_FILTER 2>/dev/null || iptables -F SBX_EGRESS_FILTER
        iptables -C FORWARD -i "$BRIDGE_NAME" -j SBX_EGRESS_FILTER 2>/dev/null || \
            iptables -I FORWARD 1 -i "$BRIDGE_NAME" -j SBX_EGRESS_FILTER

        # 0. Chặn giao tiếp ngang hàng giữa các Sandbox
        iptables -A SBX_EGRESS_FILTER -o "$BRIDGE_NAME" -j DROP

        # 1. Chặn Cloud Metadata Service (AWS/GCP/Azure/Alibaba/ECS)
        iptables -A SBX_EGRESS_FILTER -d 169.254.169.254/32 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 169.254.170.2/32 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 100.100.100.200/32 -j DROP

        # 2. Chặn toàn bộ mạng nội bộ Private LAN, Loopback, Link-Local, CGNAT, Multicast
        iptables -A SBX_EGRESS_FILTER -d 0.0.0.0/8 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 10.0.0.0/8 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 100.64.0.0/10 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 127.0.0.0/8 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 169.254.0.0/16 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 172.16.0.0/12 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 192.168.0.0/16 -j DROP
        iptables -A SBX_EGRESS_FILTER -d 224.0.0.0/4 -j DROP

        # 3. Chặn DNS trực tiếp ra ngoài (bắt buộc qua DNS Allowlist Proxy trên Bridge)
        iptables -A SBX_EGRESS_FILTER -p udp --dport 53 -j DROP
        iptables -A SBX_EGRESS_FILTER -p tcp --dport 53 -j DROP
        iptables -A SBX_EGRESS_FILTER -p tcp --dport 853 -j DROP

        # 4. Chỉ mở cổng HTTP (80) & HTTPS (443)
        iptables -A SBX_EGRESS_FILTER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A SBX_EGRESS_FILTER -p tcp -m multiport --dports 80,443 -j ACCEPT
        iptables -A SBX_EGRESS_FILTER -j DROP

        # Bảo vệ Host INPUT khỏi kết nối trái phép từ Sandbox
        iptables -N SBX_HOST_INPUT 2>/dev/null || iptables -F SBX_HOST_INPUT
        iptables -C INPUT -i "$BRIDGE_NAME" -j SBX_HOST_INPUT 2>/dev/null || \
            iptables -I INPUT 1 -i "$BRIDGE_NAME" -j SBX_HOST_INPUT
        iptables -A SBX_HOST_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A SBX_HOST_INPUT -d "$BRIDGE_IP" -p udp -m multiport --dports 53,"$DNS_PROXY_PORT" -j ACCEPT
        iptables -A SBX_HOST_INPUT -d "$BRIDGE_IP" -p tcp -m multiport --dports 53,"$DNS_PROXY_PORT" -j ACCEPT
        iptables -A SBX_HOST_INPUT -j DROP

        # NAT Masquerade
        iptables -t nat -C POSTROUTING -s 10.200.0.0/16 ! -o "$BRIDGE_NAME" -j MASQUERADE 2>/dev/null || \
            iptables -t nat -A POSTROUTING -s 10.200.0.0/16 ! -o "$BRIDGE_NAME" -j MASQUERADE

        echo "[+] Đã nạp thành công bộ quy tắc iptables (chain SBX_EGRESS_FILTER & SBX_HOST_INPUT)."
        return 0
    fi

    echo "[!] Cảnh báo: Không tìm thấy 'nft' hoặc 'iptables' trên hệ thống. Chỉ kích hoạt cô lập tầng L2/L3 Netns."
}

configure_netns_dns() {
    # Thiết lập /etc/netns/<name>/resolv.conf để ip netns exec tự động bind-mount DNS Allowlist Proxy
    local netns_etc="/etc/netns/${NETNS_NAME}"
    mkdir -p "$netns_etc"
    cat > "${netns_etc}/resolv.conf" <<EOF
# Auto-generated by Thành viên 3 Network Controller
# Tất cả truy vấn DNS được kiểm duyệt bởi DNS Allowlist Proxy trên Host Bridge
nameserver ${BRIDGE_IP}
options timeout:2 attempts:1
EOF
}

register_telemetry_hook() {
    # Hợp đồng 2: Ghi nhận ánh xạ giữa Netns, IP và Cgroup path để eBPF probe tra cứu sandbox_id
    local cgroup_v1="/sys/fs/cgroup/agent_sandbox/sbx_${SANDBOX_ID}"
    local cgroup_v2="/sys/fs/cgroup/sandbox_${SANDBOX_ID}"
    local active_cgroup="$cgroup_v1"
    if [ -d "$cgroup_v2" ]; then
        active_cgroup="$cgroup_v2"
    fi

    python3 - "$REGISTRY_FILE" "$SANDBOX_ID" "$NETNS_NAME" "$SBX_IP" "$active_cgroup" <<'PYEOF' 2>/dev/null || true
import json, os, sys, time
reg_path, sbx_id, netns, ip_addr, cg_path = sys.argv[1:6]
data = {}
if os.path.exists(reg_path):
    try:
        with open(reg_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = {}
data[sbx_id] = {
    "sandbox_id": sbx_id,
    "netns_name": netns,
    "netns_path": f"/var/run/netns/{netns}",
    "sandbox_ip": ip_addr,
    "cgroup_path": cg_path,
    "updated_at": time.time(),
}
with open(reg_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
PYEOF
}

do_setup() {
    check_root
    echo "[*] Dọn dẹp cấu hình cũ của $NETNS_NAME (nếu tồn tại)..."
    ip netns del "$NETNS_NAME" 2>/dev/null || true
    ip link del "$VETH_HOST" 2>/dev/null || true

    ensure_bridge

    echo "[*] Tạo Network Namespace: /var/run/netns/$NETNS_NAME"
    ip netns add "$NETNS_NAME"

    echo "[*] Khởi tạo cặp veth ($VETH_HOST <-> $VETH_SBX) gắn vào bridge $BRIDGE_NAME..."
    ip link add "$VETH_HOST" type veth peer name "$VETH_SBX"
    ip link set "$VETH_HOST" master "$BRIDGE_NAME"
    ip link set "$VETH_HOST" up
    ip link set "$VETH_SBX" netns "$NETNS_NAME"

    echo "[*] Cấu hình địa chỉ IP $SBX_CIDR bên trong $NETNS_NAME..."
    ip netns exec "$NETNS_NAME" ip link set lo up
    ip netns exec "$NETNS_NAME" ip addr add "$SBX_CIDR" dev "$VETH_SBX"
    ip netns exec "$NETNS_NAME" ip link set "$VETH_SBX" up
    ip netns exec "$NETNS_NAME" ip route add default via "$BRIDGE_IP"

    # Chặn IPv6 bên trong sandbox để triệt tiêu bề mặt bypass tường lửa qua kênh IPv6
    ip netns exec "$NETNS_NAME" sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true

    configure_netns_dns
    apply_firewall
    register_telemetry_hook

    echo "[+] Hoàn tất thiết lập Network Namespace & Egress Firewall!"
    echo "    - Sandbox ID : $SANDBOX_ID"
    echo "    - Netns Path : /var/run/netns/$NETNS_NAME"
    echo "    - Sandbox IP : $SBX_IP (Gateway/DNS Proxy: $BRIDGE_IP)"
}

do_teardown() {
    check_root
    echo "[*] Đang thu hồi Network Namespace $NETNS_NAME và giao diện $VETH_HOST..."
    ip netns del "$NETNS_NAME" 2>/dev/null || true
    ip link del "$VETH_HOST" 2>/dev/null || true
    rm -rf "/etc/netns/${NETNS_NAME}" 2>/dev/null || true
    echo "[+] Đã dọn dẹp hoàn tất tài nguyên mạng của $NETNS_NAME."
}

do_cleanup_all() {
    check_root
    echo "[*] Dọn dẹp toàn bộ Sandbox Network Namespaces và Bridge $BRIDGE_NAME..."
    for ns in $(ip netns list | awk '{print $1}' | grep -E '^(sandbox_|sbx_netns)' || true); do
        ip netns del "$ns" 2>/dev/null || true
        rm -rf "/etc/netns/${ns}" 2>/dev/null || true
    done
    ip link del "$BRIDGE_NAME" 2>/dev/null || true
    nft delete table inet agent_sandbox_fw 2>/dev/null || true
    nft delete table ip agent_sandbox_nat 2>/dev/null || true
    rm -f "$REGISTRY_FILE" 2>/dev/null || true
    echo "[+] Đã khôi phục hoàn toàn trạng thái mạng Host."
}

do_status() {
    echo "=== TRẠNG THÁI SANDBOX NETWORK CONTROLLER ==="
    echo "[1] Danh sách Network Namespaces:"
    ip netns list 2>/dev/null || echo "  (Không thể đọc danh sách netns)"
    echo "[2] Cầu mạng Host Bridge ($BRIDGE_NAME):"
    ip addr show "$BRIDGE_NAME" 2>/dev/null || echo "  (Bridge $BRIDGE_NAME chưa được tạo)"
    echo "[3] Bộ lọc tường lửa:"
    if command -v nft >/dev/null 2>&1 && nft list table inet agent_sandbox_fw >/dev/null 2>&1; then
        echo "  Backend hoạt động: nftables (table inet agent_sandbox_fw)"
    elif command -v iptables >/dev/null 2>&1 && iptables -L SBX_EGRESS_FILTER -n >/dev/null 2>&1; then
        echo "  Backend hoạt động: iptables (chain SBX_EGRESS_FILTER)"
    else
        echo "  Backend hoạt động: Chưa kích hoạt firewall"
    fi
}

case "$ACTION" in
    setup)
        do_setup
        ;;
    teardown)
        do_teardown
        ;;
    cleanup-all)
        do_cleanup_all
        ;;
    status)
        do_status
        ;;
    *)
        echo "Cách dùng: $0 [setup|teardown|cleanup-all|status] [sandbox_id]" >&2
        exit 1
        ;;
esac
