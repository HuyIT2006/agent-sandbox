"""
telemetry.ebpf
Thành viên 3: Module Giám sát Syscall eBPF, Phân tích Đe dọa & Auto-Killswitch.
"""

from telemetry.ebpf.collector import (
    TelemetryCollector,
    format_iso8601_utc,
    DEFAULT_AUDIT_LOG_PATH,
    DEFAULT_UNIX_SOCKET_PATH,
)
from telemetry.ebpf.killswitch import (
    ThreatDetector,
    AutoKillswitch,
    CRITICAL_BREAKOUT_PATHS,
    CRITICAL_BREAKOUT_BINARIES,
    CRITICAL_ESCAPE_SYSCALLS,
)

__all__ = [
    "TelemetryCollector",
    "ThreatDetector",
    "AutoKillswitch",
    "format_iso8601_utc",
    "DEFAULT_AUDIT_LOG_PATH",
    "DEFAULT_UNIX_SOCKET_PATH",
    "CRITICAL_BREAKOUT_PATHS",
    "CRITICAL_BREAKOUT_BINARIES",
    "CRITICAL_ESCAPE_SYSCALLS",
]
