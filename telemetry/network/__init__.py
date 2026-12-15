"""
telemetry.network
Thành viên 3: Module Cô lập Mạng, Egress Firewall & DNS Allowlist Proxy.
"""

from telemetry.network.net_controller import (
    SSRFValidator,
    NetworkNamespaceController,
    CLOUD_METADATA_NETWORKS_V4,
    PRIVATE_AND_RESERVED_NETWORKS_V4,
)
from telemetry.network.dns_proxy import (
    DNSAllowlistPolicy,
    DNSAllowlistProxy,
    build_dns_query,
    build_dns_a_response,
    build_dns_error_response,
)
from telemetry.network.file_inspector import (
    URLFileSecurityInspector,
    detect_magic_signature,
)

__all__ = [
    "SSRFValidator",
    "NetworkNamespaceController",
    "DNSAllowlistPolicy",
    "DNSAllowlistProxy",
    "URLFileSecurityInspector",
    "detect_magic_signature",
    "CLOUD_METADATA_NETWORKS_V4",
    "PRIVATE_AND_RESERVED_NETWORKS_V4",
    "build_dns_query",
    "build_dns_a_response",
    "build_dns_error_response",
]
