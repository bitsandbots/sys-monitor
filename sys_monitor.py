#!/usr/bin/env python3
"""
SysMonitor — Unified Linux System Monitor & Service Control Console
A lightweight Flask-based dashboard for monitoring and managing Ubuntu/Debian
PCs and servers *and* Raspberry Pi boards from the same codebase. Hardware is
auto-detected at boot — Pi-specific metrics (SoC, GPU memory, undervoltage/
throttle status) appear automatically when running on a Pi, and are simply
omitted on generic Linux hardware. Reads live data from /proc, /sys, and
systemctl. Also detects common local-LLM ports (Ollama, llama.cpp, vLLM,
LM Studio, text-generation-webui, and more) and reports which model(s), if
any, each one is currently serving. Integrates the hiddenscope endpoint/
connection scanner (vendored as hiddenscope_scanner.py) to flag suspicious
external connections and listening ports directly on the dashboard.

CoreConduit Consulting Services — https://coreconduit.com
License: MIT
"""

import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse
from collections import defaultdict, deque
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, render_template, request, abort

try:
    import ip_block as _ib
    import threat_detect as _td

    THREAT_AVAILABLE = True
except ImportError:  # pragma: no cover — optional companion file
    _td = None
    THREAT_AVAILABLE = False

app = Flask(__name__)

VERSION = "2.7.0"

# ═══════════════════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════════════════
CONFIG = {
    "host": os.getenv("SYSMONITOR_HOST", "0.0.0.0"),
    "port": int(os.getenv("SYSMONITOR_PORT", "8585")),
    "debug": os.getenv("SYSMONITOR_DEBUG", "false").lower() == "true",
    "auth_token": os.getenv("SYSMONITOR_TOKEN", ""),
    "config_token": os.getenv("SYSMONITOR_CONFIG_TOKEN", ""),
    # Opt-in: clients on loopback / private LAN ranges skip the token (put a
    # firewall in front of the port). Off by default, so a token is required
    # from every client unless SYSMONITOR_LAN_NO_AUTH=true.
    "lan_no_auth": os.getenv("SYSMONITOR_LAN_NO_AUTH", "false").lower() == "true",
    # Dangerous actions (blocklist changes, quarantine) never take the LAN bypass:
    # they need the bearer token from every client (see require_strict_auth).
    "strict_actions": os.getenv("SYSMONITOR_STRICT_ACTIONS", "true").lower() == "true",
    "services": [
        s.strip()
        for s in os.getenv(
            "SYSMONITOR_SERVICES",
            "ssh,nginx,docker,ollama,mosquitto,cron,avahi-daemon",
        ).split(",")
        if s.strip()
    ],
    "refresh_interval": int(os.getenv("SYSMONITOR_REFRESH", "2")),
    # Outbound alerting (disabled unless at least one destination is set)
    "alert_webhook_url": os.getenv("SYSMONITOR_ALERT_WEBHOOK_URL", ""),
    "alert_ntfy_url": os.getenv("SYSMONITOR_ALERT_NTFY_URL", ""),
    "alert_interval": float(os.getenv("SYSMONITOR_ALERT_INTERVAL", "30")),
    "alert_confirm_samples": int(os.getenv("SYSMONITOR_ALERT_CONFIRM", "2")),
    "alert_disk_percent": float(os.getenv("SYSMONITOR_ALERT_DISK_PERCENT", "90")),
    "alert_gpu_temp_c": float(os.getenv("SYSMONITOR_ALERT_GPU_TEMP", "83")),
    "alert_vram_percent": float(os.getenv("SYSMONITOR_ALERT_VRAM_PERCENT", "95")),
    # GB written per disk in 24h (needs metrics history); 0 disables.
    "alert_disk_write_gb_day": float(os.getenv("SYSMONITOR_ALERT_DISK_WRITE_GB_DAY", "500")),
    # Metrics history (SQLite). Enabled when a DB path is set explicitly or
    # systemd provides STATE_DIRECTORY (StateDirectory=sys-monitor).
    "history_db": os.getenv("SYSMONITOR_HISTORY_DB")
    or (
        str(Path(os.environ["STATE_DIRECTORY"].split(":")[0]) / "metrics.db")
        if os.getenv("STATE_DIRECTORY")
        else ""
    ),
    "history_interval": float(os.getenv("SYSMONITOR_HISTORY_INTERVAL", "60")),
    "history_days": float(os.getenv("SYSMONITOR_HISTORY_DAYS", "7")),
    # Docker monitoring is opt-in: comma-separated unix socket paths. Reading
    # a Docker socket needs access that is root-equivalent on rootful daemons.
    "docker_sockets": [
        x.strip() for x in os.getenv("SYSMONITOR_DOCKER_SOCKETS", "").split(",") if x.strip()
    ],
    "alert_ntfy_token": os.getenv("SYSMONITOR_ALERT_NTFY_TOKEN", ""),
    # Log-driven threat detection (needs the history DB for storage).
    "threat_enabled": os.getenv("SYSMONITOR_THREAT", "true").lower() == "true",
    "threat_interval": float(os.getenv("SYSMONITOR_THREAT_INTERVAL", "10")),
    "threat_learning_days": float(os.getenv("SYSMONITOR_THREAT_LEARNING_DAYS", "7")),
    "threat_retention_days": float(os.getenv("SYSMONITOR_THREAT_RETENTION_DAYS", "30")),
    "threat_notify_per_hour": int(os.getenv("SYSMONITOR_THREAT_NOTIFY_PER_HOUR", "20")),
    "threat_access_logs": [
        x.strip()
        for x in os.getenv("SYSMONITOR_ACCESS_LOGS", "/var/log/nginx/access.log").split(",")
        if x.strip()
    ],
    # Extra IPs/CIDRs that must never be flagged blockable (LAN is implicit).
    "threat_allowlist": os.getenv("SYSMONITOR_THREAT_ALLOWLIST", ""),
    # IP blocker: off | dry-run | manual | auto (enforcement via root helper).
    "block_mode": os.getenv("SYSMONITOR_BLOCK_MODE", "off").lower(),
    "block_helper": os.getenv("SYSMONITOR_BLOCK_HELPER", "/usr/local/sbin/sysmon-block"),
    "block_max_active": int(os.getenv("SYSMONITOR_BLOCK_MAX_ACTIVE", "200")),
    "block_max_per_hour": int(os.getenv("SYSMONITOR_BLOCK_MAX_PER_HOUR", "10")),
    # Base URL phones/browsers use to reach this agent; enables the one-tap
    # "Block" button on ntfy notifications (signed, single-IP, 1h expiry).
    "public_url": os.getenv("SYSMONITOR_PUBLIC_URL", "").rstrip("/"),
}

# ═══════════════════════════════════════════════════════════════════════════
# Service List Persistence
# ═══════════════════════════════════════════════════════════════════════════
_SERVICES_FILE = Path(
    os.getenv(
        "SYSMONITOR_SERVICES_FILE",
        str(Path(__file__).parent / "services.json"),
    )
)


def _load_services():
    """Load the persisted service list, falling back to CONFIG defaults."""
    if _SERVICES_FILE.exists():
        try:
            data = json.loads(_SERVICES_FILE.read_text())
            if isinstance(data, list) and all(isinstance(s, str) for s in data):
                CONFIG["services"] = [s.strip() for s in data if s.strip()]
                return
        except (json.JSONDecodeError, OSError):
            pass


def _save_services():
    """Persist the current service list to disk."""
    try:
        _SERVICES_FILE.write_text(json.dumps(CONFIG["services"], indent=2) + "\n")
    except OSError as e:
        log_event(f"Failed to save services config: {e}", "error")


# Load persisted services on import (works under WSGI and __main__)
_load_services()

# ═══════════════════════════════════════════════════════════════════════════
# Boot-time System Detection (runs once at startup)
# Works on both generic Ubuntu/Debian PCs & servers and Raspberry Pi boards —
# Pi-specific fields (soc, gpu_mb, revision, is_raspberry_pi) are populated
# only when Pi hardware is actually detected; they're safely empty/None
# otherwise.
# ═══════════════════════════════════════════════════════════════════════════
_BOOT_INFO = {}

_PI_SOC_MAP = {
    "0": "BCM2835",
    "1": "BCM2836",
    "2": "BCM2837",
    "3": "BCM2711",
    "4": "BCM2712",
}


def detect_system():
    """Detect hardware at startup and cache the result."""
    global _BOOT_INFO
    model = _read_file("/proc/device-tree/model", "").rstrip("\x00")
    revision = ""
    serial = ""
    hardware = ""

    for line in _read_file("/proc/cpuinfo").splitlines():
        if line.startswith("Revision"):
            revision = line.split(":")[-1].strip()
        elif line.startswith("Serial"):
            serial = line.split(":")[-1].strip()
        elif line.startswith("Hardware"):
            hardware = line.split(":")[-1].strip()
        elif line.startswith("Model") and not model:
            model = line.split(":")[-1].strip()

    is_pi = bool(model and ("raspberry" in model.lower() or "bcm" in hardware.lower()))

    # SoC detection from revision code (Pi only)
    soc = ""
    if is_pi and len(revision) >= 6:
        try:
            proc_id = str((int(revision, 16) >> 12) & 0xF)
            soc = _PI_SOC_MAP.get(proc_id, f"BCM_unknown({proc_id})")
        except ValueError:
            pass

    # GPU memory split (Pi-specific, via vcgencmd)
    gpu_mem = _run("vcgencmd get_mem gpu 2>/dev/null | grep -oP '\\d+'") if is_pi else ""

    # System identity
    kernel = _run("uname -r")
    arch = _run("uname -m")
    hostname = _run("hostname")
    os_name = _run("lsb_release -ds 2>/dev/null")
    if not os_name:
        for line in _read_file("/etc/os-release").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[-1].strip('"')
                break

    # CPU info
    cpu_model = ""
    cpu_vendor = ""
    for line in _read_file("/proc/cpuinfo").splitlines():
        if "model name" in line.lower():
            cpu_model = line.split(":")[-1].strip()
        if "vendor_id" in line.lower():
            cpu_vendor = line.split(":")[-1].strip()
    if not cpu_model:
        cpu_model = hardware or "Unknown CPU"
    cpu_max_freq = _read_file(
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", ""
    )
    if cpu_max_freq:
        cpu_max_freq = f"{int(cpu_max_freq) // 1000} MHz"

    # Generic PC/server hardware identity via DMI — used when there's no
    # Raspberry Pi device-tree model string to fall back on.
    if not model:
        dmi_vendor = _read_file("/sys/devices/virtual/dmi/id/sys_vendor", "")
        dmi_product = _read_file("/sys/devices/virtual/dmi/id/product_name", "")
        model = " ".join(p for p in (dmi_vendor, dmi_product) if p).strip()

    python_ver = _run("python3 --version 2>&1 | awk '{print $2}'")

    _BOOT_INFO = {
        "platform": "raspberry_pi" if is_pi else "linux",
        "is_raspberry_pi": is_pi,
        "model": model or "Generic Linux",
        "revision": revision,
        "soc": soc,
        "gpu_mb": int(gpu_mem) if gpu_mem else None,
        "hostname": hostname,
        "kernel": kernel,
        "architecture": arch,
        "os": os_name or "Unknown",
        "cpu_model": cpu_model,
        "cpu_vendor": cpu_vendor,
        "cpu_max_freq": cpu_max_freq,
        "hardware": hardware,
        "serial": serial[-8:] if serial else "",
        "python": python_ver,
        "boot_time": datetime.now().isoformat(timespec="seconds"),
    }
    return _BOOT_INFO


# ═══════════════════════════════════════════════════════════════════════════
# Auth Middleware
# ═══════════════════════════════════════════════════════════════════════════
_AUTH_FAIL_MAX = 10  # failed attempts allowed per window, per client IP
_AUTH_FAIL_WINDOW = 60  # seconds
_auth_failures: "defaultdict[str, deque]" = defaultdict(deque)
_auth_lock = threading.Lock()


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _is_lan_client(ip: str) -> bool:
    """True for loopback, RFC1918/ULA private, and link-local client addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_private or addr.is_link_local


def _auth_locked_out(ip: str) -> bool:
    """True if ip has hit the failed-auth limit inside the window."""
    now = time.time()
    with _auth_lock:
        q = _auth_failures[ip]
        while q and now - q[0] > _AUTH_FAIL_WINDOW:
            q.popleft()
        return len(q) >= _AUTH_FAIL_MAX


def _auth_record_failure(ip: str) -> None:
    with _auth_lock:
        _auth_failures[ip].append(time.time())
    _threat_push_login_fail(ip)


def _verify_bearer(token: str, ip: str) -> None:
    """Abort 429/401 unless the request carries the bearer token.

    Constant-time compare, per-IP lockout, failures logged.
    """
    if _auth_locked_out(ip):
        log_event(f"Auth lockout: {ip}", "warning")
        abort(429, description="Too many failed attempts")
    supplied = request.headers.get("Authorization", "")
    expected = f"Bearer {token}"
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        _auth_record_failure(ip)
        log_event(
            f"Auth failed: {request.method} {request.path} from {ip}",
            "warning",
        )
        abort(401, description="Unauthorized")


def _is_loopback_client(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def require_auth(f):
    """Bearer-token authentication.

    With a token configured, every request must present it (constant-time
    compare, per-IP lockout, failures logged); loopback/private-LAN clients are
    exempt only when SYSMONITOR_LAN_NO_AUTH=true. With no token configured, auth is off (as in
    upstream v2.5.1).
    """

    @wraps(f)
    def decorated(*args, **kwargs):
        token = CONFIG["auth_token"]
        ip = _client_ip()
        if token and CONFIG["lan_no_auth"] and _is_lan_client(ip):
            return f(*args, **kwargs)
        if token:
            _verify_bearer(token, ip)
        return f(*args, **kwargs)

    return decorated


def require_strict_auth(f):
    """Bearer token from EVERY client, for actions that can hurt (blocklist
    changes, quarantine): the SYSMONITOR_LAN_NO_AUTH bypass does not apply.

    With no token configured the action is available to loopback clients only,
    so an unauthenticated LAN device can never trigger it. Set
    SYSMONITOR_STRICT_ACTIONS=false to fall back to plain ``require_auth``.
    The dashboard asks for the token once per browser session (sessionStorage).
    """
    legacy = require_auth(f)

    @wraps(f)
    def decorated(*args, **kwargs):
        if not CONFIG["strict_actions"]:
            return legacy(*args, **kwargs)
        token = CONFIG["auth_token"]
        ip = _client_ip()
        if token:
            _verify_bearer(token, ip)
        elif not _is_loopback_client(ip):
            abort(
                403,
                description="This action needs SYSMONITOR_TOKEN when used from the network",
            )
        return f(*args, **kwargs)

    return decorated


def require_config_auth(f):
    """Optional second bearer-token check for routes that mutate the
    monitored-services allowlist itself (not routes that merely control an
    already-whitelisted service). Stacks on top of require_auth rather than
    replacing it -- setting SYSMONITOR_CONFIG_TOKEN alone adds a second gate
    without weakening the first. Unset (default) = no behavior change from
    the single-token model.

    Uses a distinct X-Config-Token header rather than Authorization: a
    caller needs to present both the regular token (Authorization) and this
    one in the same request when both are configured, which isn't possible
    if they share one header -- HTTP only carries one Authorization value.
    """

    @wraps(f)
    def decorated(*args, **kwargs):
        token = CONFIG["config_token"]
        if token:
            supplied = request.headers.get("X-Config-Token", "")
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                abort(401, description="Unauthorized (config token required)")
        return f(*args, **kwargs)

    return decorated


def _allowed_hosts() -> set:
    hosts = {
        h.strip().lower()
        for h in os.getenv("SYSMONITOR_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    }
    name = socket.gethostname().lower()
    hosts |= {"localhost", name, f"{name}.local"}
    return hosts


_ALLOWED_HOSTS = _allowed_hosts()


def _host_ok(hostport: str) -> bool:
    """Accept IP literals and known names only (blocks DNS rebinding)."""
    host = hostport.strip().lower()
    if host.startswith("["):
        host = host[1 : host.find("]")]
    elif host.count(":") == 1:
        host = host.split(":")[0]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host in _ALLOWED_HOSTS


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


@app.before_request
def _csrf_guard():
    """Reject DNS rebinding (bad Host) and cross-origin state-changing requests."""
    if not _host_ok(request.host):
        abort(400, description="Host not allowed")
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return
    source = request.headers.get("Origin") or request.headers.get("Referer")
    if source:
        # Exact scheme+host[:port] match; a prefix test lets
        # http://sysmon.lan.evil.com pass for http://sysmon.lan.
        src = urlparse(source)
        if (src.scheme, src.netloc) != (request.scheme, request.host):
            abort(403, description="Cross-origin request blocked")


# ═══════════════════════════════════════════════════════════════════════════
# Low-level Helpers
# ═══════════════════════════════════════════════════════════════════════════
def _read_file(path: str, default: str = "") -> str:
    """Safely read a system file."""
    try:
        return Path(path).read_text().strip()
    except (FileNotFoundError, PermissionError, OSError):
        return default


def _run(cmd: str, timeout: int = 5) -> str:
    """Run a shell command and return stdout.

    ``cmd`` runs through a shell: never put request-derived data in it. Service
    names are safe only because they come from ``CONFIG["services"]``.
    """
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, Exception):
        return ""


# ═══════════════════════════════════════════════════════════════════════════
# CPU — Differential Sampling
# ═══════════════════════════════════════════════════════════════════════════
_cpu_prev = {"total": {}, "per_core": {}}


def _parse_proc_stat():
    """Parse /proc/stat into per-cpu dicts of {user, nice, system, idle, ...}."""
    result = {}
    for line in _read_file("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        name = parts[0]  # 'cpu' or 'cpu0', 'cpu1', ...
        vals = [int(v) for v in parts[1:]]
        # user, nice, system, idle, iowait, irq, softirq, steal
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        result[name] = {"idle": idle, "total": total}
    return result


def get_cpu_usage() -> dict:
    """CPU usage via differential /proc/stat sampling."""
    global _cpu_prev
    current = _parse_proc_stat()

    def calc_pct(name):
        prev = _cpu_prev.get(name)
        cur = current.get(name)
        if not prev or not cur:
            return 0.0
        d_total = cur["total"] - prev["total"]
        d_idle = cur["idle"] - prev["idle"]
        if d_total <= 0:
            return 0.0
        return round((1.0 - d_idle / d_total) * 100, 1)

    usage = calc_pct("cpu")
    cores = []
    i = 0
    while f"cpu{i}" in current:
        cores.append(calc_pct(f"cpu{i}"))
        i += 1

    _cpu_prev = current

    # Load averages
    load_parts = _read_file("/proc/loadavg").split()
    load_avg = [float(x) for x in load_parts[:3]] if len(load_parts) >= 3 else [0, 0, 0]

    # Current frequency
    cur_freq = _read_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "")
    freq_mhz = int(cur_freq) // 1000 if cur_freq else None

    return {
        "usage": usage,
        "cores": cores,
        "core_count": len(cores) or 1,
        "load_avg": load_avg,
        "freq_mhz": freq_mhz,
    }


def get_cpu_temperature() -> float:
    """CPU temperature in °C."""
    temp_str = _read_file("/sys/class/thermal/thermal_zone0/temp", "0")
    try:
        return round(int(temp_str) / 1000.0, 1)
    except ValueError:
        return 0.0


# ═══════════════════════════════════════════════════════════════════════════
# Temperature Alerts
# ═══════════════════════════════════════════════════════════════════════════
TEMP_WARNING = 70  # °C - Start warning
TEMP_CRITICAL = 80  # °C - Red alert
TEMP_THROTTLE = 85  # °C - Pi throttles automatically


def get_temperature_status() -> dict:
    """
    Temperature with alert levels.

    Returns:
        temp_c: float - Current CPU temperature in °C
        level: 'normal' | 'warning' | 'critical' | 'throttling'
        message: str | None - Human-readable alert message
        color: str - CSS color class for UI
        throttled_status: dict | None - vcgencmd get_throttled output (Pi only)
    """
    temp = get_cpu_temperature()

    # On a Raspberry Pi, vcgencmd exposes hard throttle/undervoltage state.
    # On generic Linux this command doesn't exist, _run() returns "", and
    # throttled_status stays None — the UI simply omits it.
    throttled_raw = _run("vcgencmd get_throttled 2>/dev/null")
    throttled_status = None
    if throttled_raw and "throttled=0x" in throttled_raw:
        try:
            value = int(throttled_raw.split("=")[1].strip(), 16)
            throttled_status = {
                "undervoltage_occurred": bool(value & (1 << 0)),
                "frequency_capped_occurred": bool(value & (1 << 1)),
                "throttled_occurred": bool(value & (1 << 2)),
                "undervoltage_now": bool(value & (1 << 16)),
                "frequency_capped_now": bool(value & (1 << 17)),
                "throttled_now": bool(value & (1 << 18)),
            }
        except (ValueError, IndexError):
            pass

    if temp >= TEMP_THROTTLE:
        return {
            "temp_c": temp,
            "level": "throttling",
            "message": f"CPU at {temp}°C — system may become unstable",
            "color": "var(--red)",
            "throttled_status": throttled_status,
        }
    elif temp >= TEMP_CRITICAL:
        return {
            "temp_c": temp,
            "level": "critical",
            "message": f"CPU at {temp}°C — immediate action needed",
            "color": "var(--orange)",
            "throttled_status": throttled_status,
        }
    elif temp >= TEMP_WARNING:
        return {
            "temp_c": temp,
            "level": "warning",
            "message": f"CPU at {temp}°C — consider improving cooling",
            "color": "var(--yellow)",
            "throttled_status": throttled_status,
        }
    else:
        return {
            "temp_c": temp,
            "level": "normal",
            "message": None,
            "color": "var(--green)",
            "throttled_status": throttled_status,
        }


# ═══════════════════════════════════════════════════════════════════════════
# Power Status (Raspberry Pi voltage/throttle monitoring)
# ═══════════════════════════════════════════════════════════════════════════
def get_power_status() -> dict:
    """
    Read Pi voltage/frequency throttle status via vcgencmd, if available.
    There's no universal equivalent for generic desktop/server Linux, so on
    non-Pi hardware this simply reports unavailable and the UI hides it.

    Returns:
        available: bool - Is power monitoring available on this hardware?
        undervoltage_occurred: bool - Has undervoltage happened?
        undervoltage_now: bool - Currently experiencing undervoltage?
        frequency_capped_occurred: bool - Has frequency been capped?
        frequency_capped_now: bool - Currently capped?
        throttled_now: bool - Currently throttled?
    """
    throttled = _run("vcgencmd get_throttled 2>/dev/null")

    if throttled and "throttled=0x" in throttled:
        try:
            value = int(throttled.split("=")[1].strip(), 16)
            return {
                "available": True,
                "undervoltage_occurred": bool(value & (1 << 0)),
                "frequency_capped_occurred": bool(value & (1 << 1)),
                "throttled_occurred": bool(value & (1 << 2)),
                "undervoltage_now": bool(value & (1 << 16)),
                "frequency_capped_now": bool(value & (1 << 17)),
                "throttled_now": bool(value & (1 << 18)),
                "throttled_raw": throttled.strip(),
            }
        except (ValueError, IndexError):
            pass

    return {
        "available": False,
        "undervoltage_occurred": False,
        "frequency_capped_occurred": False,
        "throttled_now": False,
    }


# ═══════════════════════════════════════════════════════════════════════════
# System Stability & Critical Services
# ═══════════════════════════════════════════════════════════════════════════
def get_critical_services_status() -> list:
    """
    Check if critical system services are running.

    Monitors: systemd-journald, dbus, cron, systemd-networkd (or networking)
    Returns list of failed critical services.
    """
    critical = ["systemd-journald", "dbus", "cron"]
    # Add the networking service that actually exists on this system
    if _run("systemctl is-active systemd-networkd 2>/dev/null") in ("active", "inactive"):
        critical.append("systemd-networkd")
    elif _run("systemctl is-active networking 2>/dev/null") in ("active", "inactive"):
        critical.append("networking")

    failed = []
    for svc in critical:
        active = _run(f"systemctl is-active {svc} 2>/dev/null")
        if active != "active":
            failed.append({"name": svc, "state": active or "unknown", "critical": True})
    return failed


def get_system_stability() -> dict:
    """
    Detect system-wide issues:
    - OOM killer activity
    - Kernel panics / critical errors
    - Service restart loops
    """
    issues = []

    # Check for recent OOM events
    oom_check = _run(
        "journalctl -p err -n 50 --no-pager 2>/dev/null | grep -i 'out of memory' | tail -1"
    )
    if oom_check:
        issues.append(
            {
                "type": "oom",
                "severity": "critical",
                "message": "Out of memory condition detected",
            }
        )

    # Check for kernel critical errors
    panic_check = _run("journalctl -p crit -n 20 --no-pager 2>/dev/null | tail -1")
    if panic_check and "kernel" in panic_check.lower():
        issues.append(
            {"type": "kernel", "severity": "critical", "message": panic_check[:100]}
        )

    # Check for service restart loops (>5 restarts in recent logs)
    restart_count = _run(
        "journalctl -p warning -n 100 --no-pager 2>/dev/null | grep -c 'restart job'"
    )
    try:
        restart_count = int(restart_count or 0)
    except ValueError:
        restart_count = 0

    if restart_count > 5:
        issues.append(
            {
                "type": "restart_loop",
                "severity": "warning",
                "message": f"Service restart loop detected ({restart_count} restarts)",
            }
        )

    return {"stable": len(issues) == 0, "issues": issues}


# ═══════════════════════════════════════════════════════════════════════════
# Memory
# ═══════════════════════════════════════════════════════════════════════════
def get_memory() -> dict:
    """Memory stats from /proc/meminfo."""
    info = {}
    for line in _read_file("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            info[parts[0].rstrip(":")] = int(parts[1])

    total = info.get("MemTotal", 0)
    free = info.get("MemFree", 0)
    available = info.get("MemAvailable", 0)
    buffers = info.get("Buffers", 0)
    cached = info.get("Cached", 0)
    used = total - free - buffers - cached

    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)

    return {
        "total_mb": round(total / 1024, 1),
        "used_mb": round(max(used, 0) / 1024, 1),
        "free_mb": round(free / 1024, 1),
        "available_mb": round(available / 1024, 1),
        "cached_mb": round(cached / 1024, 1),
        "buffers_mb": round(buffers / 1024, 1),
        "swap_total_mb": round(swap_total / 1024, 1),
        "swap_used_mb": round((swap_total - swap_free) / 1024, 1),
        "gpu_mb": _BOOT_INFO.get("gpu_mb"),
        "percent": round(max(used, 0) / total * 100, 1) if total > 0 else 0.0,
    }


# ═══════════════════════════════════════════════════════════════════════════
# Storage
# ═══════════════════════════════════════════════════════════════════════════
def get_storage() -> list:
    """Mounted filesystem usage via df."""
    output = _run(
        "df -BM --output=source,target,size,used,avail,pcent,fstype "
        "-x devtmpfs -x squashfs -x overlay -x tmpfs 2>/dev/null"
    )
    devices = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 7 and not parts[1].startswith("/snap"):
            devices.append(
                {
                    "device": parts[0],
                    "mount": parts[1],
                    "total_mb": int(parts[2].rstrip("M")),
                    "used_mb": int(parts[3].rstrip("M")),
                    "avail_mb": int(parts[4].rstrip("M")),
                    "percent": int(parts[5].rstrip("%")),
                    "fstype": parts[6],
                }
            )
    return devices


# ═══════════════════════════════════════════════════════════════════════════
# Network — Rate Tracking
# ═══════════════════════════════════════════════════════════════════════════
_net_lock = threading.Lock()
_net_prev = {}
_net_prev_time = 0.0


def get_network() -> dict:
    """Network interfaces with throughput rates (bytes/sec)."""
    global _net_prev_time
    now = time.time()

    interfaces = []
    rates = {}

    net_path = Path("/sys/class/net")
    if not net_path.exists():
        return {"interfaces": [], "rates": {}}

    with _net_lock:
        elapsed = now - _net_prev_time if _net_prev_time > 0 else 1.0
        _net_prev_time = now

        for iface_dir in sorted(net_path.iterdir()):
            name = iface_dir.name
            if name == "lo":
                continue

            state = _read_file(f"/sys/class/net/{name}/operstate", "unknown")
            mac = _read_file(f"/sys/class/net/{name}/address", "—")
            ip_out = _run(
                f"ip -4 addr show {name} 2>/dev/null | grep -oP 'inet \\K[\\d.]+'"
            )
            rx = int(_read_file(f"/sys/class/net/{name}/statistics/rx_bytes", "0"))
            tx = int(_read_file(f"/sys/class/net/{name}/statistics/tx_bytes", "0"))

            prev = _net_prev.get(name, {"rx": rx, "tx": tx})
            rx_rate = max(0, round((rx - prev["rx"]) / elapsed)) if elapsed > 0 else 0
            tx_rate = max(0, round((tx - prev["tx"]) / elapsed)) if elapsed > 0 else 0
            _net_prev[name] = {"rx": rx, "tx": tx}

            def _stat(key: str, _n: str = name) -> int:
                raw = _read_file(f"/sys/class/net/{_n}/statistics/{key}", "0")
                return int(raw) if raw.isdigit() else 0

            interfaces.append(
                {
                    "name": name,
                    "state": state,
                    "mac": mac,
                    "ip": ip_out or "—",
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "rx_mb": round(rx / (1024 * 1024), 2),
                    "tx_mb": round(tx / (1024 * 1024), 2),
                    "rx_errors": _stat("rx_errors"),
                    "tx_errors": _stat("tx_errors"),
                    "rx_dropped": _stat("rx_dropped"),
                    "tx_dropped": _stat("tx_dropped"),
                }
            )
            rates[name] = {"rx_rate": rx_rate, "tx_rate": tx_rate}

    return {"interfaces": interfaces, "rates": rates}


# ═══════════════════════════════════════════════════════════════════════════
# Disk I/O — Rate Tracking (/proc/diskstats)
# ═══════════════════════════════════════════════════════════════════════════
_SECTOR_BYTES = 512  # /proc/diskstats always counts 512-byte sectors
_DISK_SKIP = re.compile(r"^(loop|ram|zram|dm-|sr|fd)\d*")
_DISK_PART = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+)\d+$|^(nvme\d+n\d+|mmcblk\d+)p\d+$")
_disk_lock = threading.Lock()
_disk_prev: dict = {}
_disk_prev_time = 0.0


def _parse_diskstats(text: str) -> dict:
    """Parse /proc/diskstats into whole-disk cumulative counters.

    Args:
        text: Raw contents of /proc/diskstats.

    Returns:
        Mapping of device name to read/write sector, op and io-time counters.
        Partitions, loop, ram, zram and device-mapper devices are skipped.
    """
    disks = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) < 14:
            continue
        name = f[2]
        if _DISK_SKIP.match(name) or _DISK_PART.match(name):
            continue
        try:
            disks[name] = {
                "reads": int(f[3]),
                "read_sectors": int(f[5]),
                "writes": int(f[7]),
                "write_sectors": int(f[9]),
                "io_ms": int(f[12]),
            }
        except ValueError:
            continue
    return disks


def get_disk_io() -> dict:
    """Per-disk throughput (bytes/s), IOPS and busy % since the last call.

    Returns:
        {"disks": {name: {read_bps, write_bps, read_iops, write_iops,
        busy_percent}}}. The first call after startup reports zero rates.
    """
    global _disk_prev_time
    now = time.time()
    current = _parse_diskstats(_read_file("/proc/diskstats"))
    out = {}
    with _disk_lock:
        elapsed = now - _disk_prev_time if _disk_prev_time > 0 else 0.0
        _disk_prev_time = now
        for name, c in current.items():
            prev = _disk_prev.get(name)
            if prev is None or elapsed <= 0:
                rates = dict(read_bps=0, write_bps=0, read_iops=0, write_iops=0, busy_percent=0.0)
            else:
                d = {k: max(0, c[k] - prev[k]) for k in c}
                rates = {
                    "read_bps": round(d["read_sectors"] * _SECTOR_BYTES / elapsed),
                    "write_bps": round(d["write_sectors"] * _SECTOR_BYTES / elapsed),
                    "read_iops": round(d["reads"] / elapsed, 1),
                    "write_iops": round(d["writes"] / elapsed, 1),
                    "busy_percent": min(100.0, round(d["io_ms"] / (elapsed * 10), 1)),
                }
            out[name] = rates
        _disk_prev.clear()
        _disk_prev.update(current)
    return {"disks": out}


# Each consumer keeps its own sample, so polling by one cannot shorten another's window.
_writers_api_prev: dict = {}
_writers_alert_prev: dict = {}
_writers_lock = threading.Lock()


def get_top_writers(prev: dict, limit: int = 10) -> list:
    """Processes that wrote the most to disk since the last call with ``prev``.

    Args:
        prev: Caller-owned sample state, updated in place. Empty on first use.
        limit: Maximum number of processes returned.

    Returns:
        [{"pid", "name", "write_bps"}] sorted by rate, idle processes omitted.
        Processes whose /proc/<pid>/io is unreadable (non-root) are skipped.
    """
    with _writers_lock:
        now = time.time()
        current: dict = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            io = _read_file(f"/proc/{entry}/io")
            found = re.search(r"^write_bytes: (\d+)", io, re.MULTILINE)
            # Field 22 (start time) tells a reused PID from the original.
            stat = _read_file(f"/proc/{entry}/stat").rpartition(")")[2].split()
            if found and len(stat) > 19:
                current[(int(entry), stat[19])] = int(found.group(1))
        before = prev.get("bytes", {})
        elapsed = now - prev.get("time", now)
        prev.update(bytes=current, time=now)
    if elapsed <= 0:
        return []
    deltas = sorted(
        ((v - before[k], k[0]) for k, v in current.items() if k in before and v > before[k]),
        reverse=True,
    )
    return [
        {"pid": pid, "name": _read_file(f"/proc/{pid}/comm", "?"), "write_bps": round(d / elapsed)}
        for d, pid in deltas[:limit]
    ]


# ═══════════════════════════════════════════════════════════════════════════
# Disk Health — smartctl (NVMe/SATA) and sysfs (eMMC)
# ═══════════════════════════════════════════════════════════════════════════
_HEALTH_TTL = 3600  # wear moves slowly; avoid querying drives on every poll
_health_lock = threading.Lock()
_health_cache: dict = {"time": 0.0, "disks": {}}


def _emmc_health(name: str) -> dict:
    """Wear data an eMMC publishes in sysfs. SD cards publish none."""
    base = f"/sys/block/{name}/device"
    try:
        life = max(int(x, 16) for x in _read_file(f"{base}/life_time").split())
        pre_eol = int(_read_file(f"{base}/pre_eol_info"), 16)
    except ValueError:
        return {"available": False, "reason": "no wear data (SD cards report none)"}
    # life_time is in 10% steps (1 = 0-10% used); 0 means not reported.
    return {
        "available": bool(life or pre_eol),
        "percent_used": min(life * 10, 100) if life else None,
        "pre_eol": pre_eol or None,
    }


def _smart_health(name: str) -> dict:
    """Health fields from ``smartctl --json``; None where the drive has none."""
    # name is a kernel device name from /proc/diskstats, never request data.
    # The exit status is a bitmask, so JSON is parsed whatever it was.
    out = _run(f"sudo -n smartctl --json -n standby -a /dev/{name}", timeout=10)
    try:
        data = json.loads(out)
    except ValueError:
        return {"available": False, "reason": "smartctl not installed or gave no output"}
    passed = data.get("smart_status", {}).get("passed")
    nvme = data.get("nvme_smart_health_information_log", {})
    # smartctl 7.4 reports NVMe wear and spare only inside the NVMe log.
    used = nvme.get("percentage_used", data.get("endurance_used", {}).get("current_percent"))
    if passed is None and not nvme and used is None:
        messages = data.get("smartctl", {}).get("messages") or [{}]
        return {"available": False, "reason": messages[0].get("string", "no SMART data")}
    spare = data.get("spare_available", {})
    hours = data.get("power_on_time", {}).get("hours")
    units = nvme.get("data_units_written")
    written = None if units is None else units * 512_000  # NVMe data unit
    return {
        "available": True,
        "model": data.get("model_name"),
        "passed": passed,
        "critical_warning": nvme.get("critical_warning"),
        "percent_used": used,
        "available_spare": nvme.get("available_spare", spare.get("current_percent")),
        "spare_threshold": nvme.get(
            "available_spare_threshold", spare.get("threshold_percent")
        ),
        "media_errors": nvme.get("media_errors"),
        "power_on_hours": hours,
        "written_tb": None if written is None else round(written / 1e12, 2),
        "gb_per_power_on_day": (
            round(written / 1e9 / hours * 24) if written is not None and hours else None
        ),
    }


def get_disk_health() -> dict:
    """Health of every whole disk, cached for _HEALTH_TTL seconds.

    Returns:
        {"disks": {name: {"available": bool, ...}}}. Unavailable disks carry a
        "reason". "problems" lists what the alert rules would flag.
    """
    with _health_lock:
        if time.time() - _health_cache["time"] >= _HEALTH_TTL:
            _health_cache["disks"] = {
                name: _emmc_health(name) if name.startswith("mmcblk") else _smart_health(name)
                for name in _parse_diskstats(_read_file("/proc/diskstats"))
            }
            for health in _health_cache["disks"].values():
                failing, wearing = _disk_health_problems(health)
                health["problems"] = failing + wearing
            _health_cache["time"] = time.time()
        return {"disks": _health_cache["disks"]}


def _disk_health_problems(h: dict) -> tuple:
    """Split one disk's health record into (failing, wearing) descriptions."""
    failing, wearing = [], []
    spare, floor = h.get("available_spare"), h.get("spare_threshold")
    if h.get("passed") is False:
        failing.append("SMART self-assessment failed")
    if h.get("critical_warning"):
        failing.append(f"NVMe critical warning 0x{h['critical_warning']:02x}")
    if spare is not None and floor is not None and spare < floor:
        failing.append(f"spare capacity {spare}% is below {floor}%")
    if h.get("pre_eol") == 3:
        failing.append("eMMC reserved blocks nearly exhausted")
    if (h.get("percent_used") or 0) >= 80:
        wearing.append(f"{h['percent_used']}% of rated endurance used")
    if h.get("media_errors"):
        wearing.append(f"{h['media_errors']} media error(s)")
    if h.get("pre_eol") == 2:
        wearing.append("eMMC has used 80% of its reserved blocks")
    return failing, wearing


# ═══════════════════════════════════════════════════════════════════════════
# GPU — NVIDIA via nvidia-smi
# ═══════════════════════════════════════════════════════════════════════════
_GPU_QUERY = (
    "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,"
    "temperature.gpu,power.draw,power.limit --format=csv,noheader,nounits"
)
_GPU_APPS_QUERY = (
    "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name,used_memory "
    "--format=csv,noheader,nounits"
)


def _num(val: str):
    """Parse an nvidia-smi numeric field; '[N/A]' and junk become None."""
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def get_gpu() -> dict:
    """NVIDIA GPU utilisation, VRAM, temperature, power and VRAM consumers.

    Returns:
        {"available": bool, "gpus": [...], "processes": [...]}. When
        nvidia-smi is missing or fails, available is False and lists are
        empty (graceful degrade, same as power_status on non-Pi hosts).
    """
    raw = _run(_GPU_QUERY, timeout=4)
    gpus = []
    for line in raw.splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) < 8:
            continue
        used, total = _num(f[3]), _num(f[4])
        gpus.append(
            {
                "index": int(f[0]) if f[0].isdigit() else len(gpus),
                "name": f[1],
                "util_percent": _num(f[2]),
                "mem_used_mb": used,
                "mem_total_mb": total,
                "mem_percent": round(used / total * 100, 1) if used is not None and total else None,
                "temp_c": _num(f[5]),
                "power_w": _num(f[6]),
                "power_limit_w": _num(f[7]),
            }
        )
    if not gpus:
        return {"available": False, "gpus": [], "processes": []}

    procs = []
    for line in _run(_GPU_APPS_QUERY, timeout=4).splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) < 4 or not f[1].isdigit():
            continue
        procs.append(
            {"pid": int(f[1]), "name": ",".join(f[2:-1]), "mem_used_mb": _num(f[-1])}
        )
    procs.sort(key=lambda p: p["mem_used_mb"] or 0, reverse=True)
    return {"available": True, "gpus": gpus, "processes": procs}


# ═══════════════════════════════════════════════════════════════════════════
# Processes
# ═══════════════════════════════════════════════════════════════════════════
def get_top_processes(limit: int = 12) -> list:
    """Top processes by CPU usage."""
    output = _run(f"ps aux --sort=-%cpu | head -n {limit + 1}")
    processes = []
    for line in output.splitlines()[1:]:
        parts = line.split(None, 10)
        if len(parts) >= 11:
            processes.append(
                {
                    "user": parts[0],
                    "pid": int(parts[1]),
                    "cpu": float(parts[2]),
                    "mem": float(parts[3]),
                    "command": parts[10][:140],
                }
            )
    return processes


def kill_process(pid: int, sig: int = 15) -> dict:
    """Send a signal to a process. Default SIGTERM (15), or SIGKILL (9)."""
    if pid <= 1:
        return {"success": False, "error": "Refusing to signal PID <= 1"}
    allowed_signals = {9, 15}
    if sig not in allowed_signals:
        return {"success": False, "error": f"Signal {sig} not allowed"}
    try:
        os.kill(pid, sig)
        return {"success": True, "pid": pid, "signal": sig}
    except ProcessLookupError:
        return {"success": False, "error": f"PID {pid} not found"}
    except PermissionError:
        # Fall back to sudo kill
        result = subprocess.run(
            ["sudo", "kill", f"-{sig}", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return {
            "success": result.returncode == 0,
            "pid": pid,
            "signal": sig,
            "stderr": result.stderr.strip(),
        }


# ═══════════════════════════════════════════════════════════════════════════
# Uptime
# ═══════════════════════════════════════════════════════════════════════════
def get_uptime() -> dict:
    """System uptime."""
    raw = _read_file("/proc/uptime")
    if raw:
        seconds = int(float(raw.split()[0]))
        d = seconds // 86400
        h = (seconds % 86400) // 3600
        m = (seconds % 3600) // 60
        return {
            "seconds": seconds,
            "formatted": f"{d}d {h}h {m}m",
            "days": d,
            "hours": h,
            "minutes": m,
        }
    return {"seconds": 0, "formatted": "unknown", "days": 0, "hours": 0, "minutes": 0}


# ═══════════════════════════════════════════════════════════════════════════
# Service Management
# ═══════════════════════════════════════════════════════════════════════════
def get_services() -> list:
    """Get status of configured services."""
    services = []
    for svc in CONFIG["services"]:
        active_raw = _run(f"systemctl is-active {svc} 2>/dev/null")
        enabled_raw = _run(f"systemctl is-enabled {svc} 2>/dev/null")
        desc = _run(f"systemctl show {svc} --property=Description --value 2>/dev/null")
        services.append(
            {
                "name": svc,
                "active": active_raw == "active",
                "active_state": active_raw or "unknown",
                "enabled": enabled_raw == "enabled",
                "enabled_state": enabled_raw or "unknown",
                "description": desc or svc,
            }
        )
    return services


def control_service(name: str, action: str) -> dict:
    """Control a systemd service."""
    if name not in CONFIG["services"]:
        return {"success": False, "error": f"Service '{name}' not in allowed list"}

    valid_actions = {"start", "stop", "restart", "enable", "disable"}
    if action not in valid_actions:
        return {"success": False, "error": f"Invalid action: {action}"}

    try:
        result = subprocess.run(
            ["sudo", "systemctl", action, name],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return {
            "success": result.returncode == 0,
            "service": name,
            "action": action,
            "stderr": result.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Timeout: systemctl {action} {name}"}


# ═══════════════════════════════════════════════════════════════════════════
# Power Controls
# ═══════════════════════════════════════════════════════════════════════════
_POWER_COMMANDS = {
    "reboot": ["sudo", "reboot"],
    "shutdown": ["sudo", "shutdown", "-h", "now"],
}


def system_power(action: str) -> dict:
    """Reboot or shutdown."""
    cmd = _POWER_COMMANDS.get(action)
    if not cmd:
        return {"success": False, "error": "Invalid power action"}
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return {
            "success": result.returncode == 0,
            "action": action,
            "stderr": result.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Timeout: {action}"}


# ═══════════════════════════════════════════════════════════════════════════
# Open Ports (0-49151 — well-known + registered range; excludes the IANA
# ephemeral/dynamic port range 49152-65535 so short-lived client sockets
# don't clutter the list)
# ═══════════════════════════════════════════════════════════════════════════
# Common service name to default port mappings
_SERVICE_PORTS = {
    # Well-known network services
    "ssh": 22,
    "sshd": 22,
    "http": 80,
    "nginx": 80,
    "apache2": 80,
    "apache": 80,
    "httpd": 80,
    "https": 443,
    "ssl": 443,
    "mysql": 3306,
    "mysqld": 3306,
    "mariadb": 3306,
    "postgresql": 5432,
    "postgres": 5432,
    "redis": 6379,
    "redis-server": 6379,
    "mongodb": 27017,
    "mongod": 27017,
    "docker": 2375,
    "ftp": 21,
    "vsftpd": 21,
    "proftpd": 21,
    "dns": 53,
    "named": 53,
    "bind9": 53,
    "smtp": 25,
    "postfix": 25,
    "sendmail": 25,
    "imap": 143,
    "dovecot": 143,
    "pop3": 110,
    "ntp": 123,
    "ntpd": 123,
    "chrony": 123,
    "vnc": 5900,
    "vncserver": 5900,
    "mosquitto": 1883,
    "grafana-server": 3000,
    "grafana": 3000,
    "prometheus": 9090,
    "node_exporter": 9100,
    "nodered": 1880,
    "node-red": 1880,
    "chromadb": 8000,
    # Local LLM / AI model-serving services (see LLM_PORTS below for the
    # subset that's actively probed for a served model)
    "ollama": 11434,
    "llama-server": 8080,
    "llama.cpp": 8080,
    "llamafile": 8080,
    "lmstudio": 1234,
    "lm-studio": 1234,
    "text-generation-webui": 5000,
    "textgen-webui": 5000,
    "oobabooga": 5000,
    "koboldcpp": 5001,
    "kobold": 5001,
    "vllm": 8000,
    "localai": 8080,
    "tgi": 8080,
    "text-generation-inference": 8080,
    "gpt4all": 4891,
    "litellm": 4000,
    "openwebui": 8080,
    "open-webui": 8080,
    "jan": 1337,
    "rag-chatbot": 7860,
    # SysMonitor itself
    "sys-monitor": 8585,
    "sysmonitor": 8585,
    "sys-monitor-hub": 8686,
    "sysmonitor-hub": 8686,
    # Other homelab / custom apps — extend as needed
    "rpi-fleet": 5088,
    "coreai": 5050,
    "nexus": 8000,
    "docsync-web": 8484,
    "wiki-notebook": 5001,
    "flow-analyzer": 8090,
    "clippy": 5080,
}

# Ports above this are the IANA ephemeral/dynamic range — never relevant to
# service discovery, so we exclude them from the open-ports scan.
_MAX_SCANNED_PORT = 49151


def get_open_ports() -> list:
    """Get all listening TCP/UDP ports in the well-known + registered range."""
    ports = []
    # ss -tuln = TCP/UDP, listening, numeric ports
    # TCP uses LISTEN state, UDP uses UNCONN
    # Format: Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port
    output = _run("ss -tuln 2>/dev/null | grep -E 'LISTEN|UNCONN'")
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        local = parts[4]  # Local Address:Port (index 4, not 3)
        if ":" not in local:
            continue
        # Handle IPv6 [addr]:port and IPv4 addr:port
        if local.startswith("["):
            addr_port = local.rsplit(":", 1)
            addr = addr_port[0].strip("[]") if len(addr_port) == 2 else "*"
            port_str = addr_port[1] if len(addr_port) == 2 else ""
        else:
            addr_port = local.rsplit(":", 1)
            addr = addr_port[0] or "*" if len(addr_port) == 2 else "*"
            port_str = addr_port[1] if len(addr_port) == 2 else ""
        try:
            port = int(port_str)
            if port > _MAX_SCANNED_PORT:
                continue
            netid = parts[0].lower()
            ports.append(
                {
                    "port": port,
                    "protocol": "tcp" if "tcp" in netid else "udp",
                    "address": addr if addr else "*",
                }
            )
        except ValueError:
            continue
    # Sort by port number, then dedupe by (port, protocol)
    ports.sort(key=lambda x: (x["port"], x["protocol"]))
    return list({(p["port"], p["protocol"]): p for p in ports}.values())


def get_services_with_ports() -> list:
    """Get services with port information, including unknown ports."""
    # Get configured services and their status
    services = get_services()
    ports = get_open_ports()

    # Find which ports are associated with monitored services
    ports_with_services = []
    used_ports = set()

    for port_info in ports:
        port = port_info["port"]
        # Try to find a matching service
        matching_service = None
        for svc in services:
            name_lower = svc["name"].lower()
            # Check if this service typically uses this port
            expected_port = _SERVICE_PORTS.get(name_lower)
            if expected_port == port:
                matching_service = svc["name"]
                break
            # Also check common variations
            for key, p in _SERVICE_PORTS.items():
                if p == port and (key in name_lower or name_lower in key):
                    matching_service = svc["name"]
                    break
            if matching_service:
                break

        if matching_service:
            used_ports.add(port)
            ports_with_services.append(
                {
                    **port_info,
                    "service": matching_service,
                    "known": True,
                }
            )
        else:
            ports_with_services.append(
                {
                    **port_info,
                    "service": None,
                    "known": False,
                }
            )

    # Add services that might not be listening (stopped services)
    result = []
    for svc in services:
        svc_ports = [p for p in ports_with_services if p.get("service") == svc["name"]]
        if svc_ports:
            # Use the first matching port for this service
            result.append(
                {
                    **svc,
                    "port": svc_ports[0]["port"],
                    "protocol": svc_ports[0]["protocol"],
                    "known": True,
                }
            )
        else:
            # Service not listening (stopped or no port)
            result.append(
                {
                    **svc,
                    "port": None,
                    "protocol": None,
                    "known": True,
                }
            )

    # Add unknown ports (not associated with any monitored service)
    for port_info in ports_with_services:
        if not port_info.get("service") and port_info["port"] not in used_ports:
            result.append(
                {
                    "name": None,
                    "port": port_info["port"],
                    "protocol": port_info["protocol"],
                    "address": port_info["address"],
                    "active": False,
                    "enabled": False,
                    "description": f"Port {port_info['port']}/{port_info['protocol']}",
                    "known": False,
                }
            )

    # Sort: known services first, then by port (None ports go last)
    result.sort(key=lambda x: (not x.get("known", False), x.get("port") or 99999))
    return result


# ═══════════════════════════════════════════════════════════════════════════
# LLM Model-Serving Detection
#
# Beyond just noticing that a port is open, this checks whether it's
# actually an LLM inference server and, if so, which model(s) it currently
# has loaded/available — so the dashboard can show "Ollama :11434 —
# serving llama3:8b" rather than just "port 11434 open".
# ═══════════════════════════════════════════════════════════════════════════
# Well-known local-LLM ports to actively probe when found listening. This is
# a superset hint list — probing is response-driven (see _probe_llm_port),
# so a port doesn't need to be in this table to be recognized so long as a
# monitored service name looks LLM-related (see _LLM_NAME_HINTS below).
LLM_PORTS = {
    11434: "Ollama",
    8080: "llama.cpp / LocalAI / TGI / OpenWebUI",
    1234: "LM Studio",
    5000: "text-generation-webui",
    5001: "KoboldCpp",
    8000: "vLLM",
    4891: "GPT4All",
    4000: "LiteLLM",
    1337: "Jan.ai",
    7860: "Gradio UI (text-generation-webui / RAG chatbot)",
}

# Ports that reject keyless requests and log a traceback for each one (LiteLLM).
_AUTH_REQUIRED_PORTS = {4000}

_LLM_NAME_HINTS = (
    "ollama",
    "llama",
    "gpt",
    "llm",
    "vllm",
    "kobold",
    "localai",
    "lmstudio",
    "lm-studio",
    "textgen",
    "text-generation",
    "tgi",
    "litellm",
    "jan",
    "chatbot",
    "rag",
    "openwebui",
    "open-webui",
)


def _http_get_json(url: str, timeout: float = 1.2):
    """GET a URL and parse the JSON body. Returns None on any failure —
    connection refused, timeout, non-200 status, or non-JSON body."""
    try:
        req = urllib.request.Request(
            url, headers={"Accept": "application/json", "User-Agent": "SysMonitor/2.3"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _probe_llm_port(port: int) -> dict:
    """
    Probe a listening port to see whether it's serving an LLM API and,
    if so, which model(s) are currently loaded/available.

    Tries the Ollama native API first (/api/tags), then the OpenAI-
    compatible /v1/models endpoint used by llama.cpp, vLLM, LocalAI,
    LM Studio, text-generation-webui, TGI, LiteLLM, GPT4All, and others.
    """
    if port in _AUTH_REQUIRED_PORTS:
        return {"serving": False, "api": None, "models": []}

    base = f"http://127.0.0.1:{port}"

    data = _http_get_json(f"{base}/api/tags")
    if isinstance(data, dict) and isinstance(data.get("models"), list):
        models = [
            m.get("name") or m.get("model")
            for m in data["models"]
            if isinstance(m, dict) and (m.get("name") or m.get("model"))
        ]
        if models:
            return {"serving": True, "api": "ollama", "models": models}

    data = _http_get_json(f"{base}/v1/models")
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        models = [
            m.get("id")
            for m in data["data"]
            if isinstance(m, dict) and m.get("id")
        ]
        if models:
            return {"serving": True, "api": "openai-compatible", "models": models}

    return {"serving": False, "api": None, "models": []}


def get_llm_services() -> list:
    """
    Detect common LLM-serving ports among currently listening ports and,
    for each one found, check whether it's actively serving a model.

    Returns a list of:
        port: int, label: str, serving: bool, api: str | None,
        models: list[str]
    """
    open_ports = {p["port"] for p in get_open_ports()}
    candidates = {port: label for port, label in LLM_PORTS.items() if port in open_ports}

    # Also probe the port of any monitored service whose name looks
    # LLM-related, even if its port isn't in the well-known LLM_PORTS list
    # above (e.g. a custom LLM server run on a non-standard port).
    for svc in CONFIG["services"]:
        name_l = svc.lower()
        if any(hint in name_l for hint in _LLM_NAME_HINTS):
            port = _SERVICE_PORTS.get(name_l)
            if port and port in open_ports and port not in candidates:
                candidates[port] = svc

    results = []
    for port, label in sorted(candidates.items()):
        probe = _probe_llm_port(port)
        results.append({"port": port, "label": label, **probe})

    return results


def get_agent_wiring() -> dict:
    """Which agentic CLI on this host is wired to which gateway model alias,
    and whether that alias actually resolves — via `cc-configure-agent --list
    --json` (fleet-ops/cc-configure-agent.py), the same tool `cc-load` uses.
    Not present on non-Tier-P hosts, so this degrades to unavailable rather
    than erroring.
    """
    raw = _run("cc-configure-agent --list --json", timeout=8)
    if not raw:
        return {"available": False, "agents": []}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"available": False, "agents": []}
    return {"available": True, "agents": data.get("agents", [])}


# ═══════════════════════════════════════════════════════════════════════════
# Security Monitoring — hiddenscope integration
#
# hiddenscope (github.com/coreconduit/hiddenscope) is a stdlib-only Linux
# endpoint/connection scanner: it scores active external connections and
# listening ports against known C2/backdoor indicators (Metasploit, NetBus,
# Back Orifice, Tor, ADB, etc.), and can optionally static-scan a directory
# for embedded secrets/reverse-shell patterns. It's vendored unmodified as
# `hiddenscope_scanner.py` alongside this file — no extra dependency beyond
# stdlib, matching SysMonitor's own "reads /proc, /sys, and shells out to
# standard tools" philosophy. If that file is missing, every security
# feature here degrades to "unavailable" rather than erroring.
# ═══════════════════════════════════════════════════════════════════════════
try:
    import hiddenscope_scanner as _hs

    HIDDENSCOPE_AVAILABLE = True
except ImportError:  # pragma: no cover — optional companion file
    _hs = None
    HIDDENSCOPE_AVAILABLE = False

# Minimum severity (info|low|medium|high|critical) that counts as
# "actionable" for the dashboard alert card. Live connection scoring only
# ever produces "high" (suspicious port/exe) or "info" (plain external
# connection), so "high" is the meaningful cutoff; static scans can also
# surface "medium"/"critical" findings (e.g. embedded credentials).
HIDDENSCOPE_MIN_SEVERITY = os.getenv("HIDDENSCOPE_MIN_SEVERITY", "high")

# Fixed, server-configured directory for the optional on-demand static scan.
# Intentionally NOT taken from the API request — accepting an arbitrary
# filesystem path from the web UI would turn "scan for secrets" into a
# path-traversal / DoS vector. Empty (default) disables the static-scan
# endpoint entirely.
HIDDENSCOPE_SCAN_PATH = os.getenv("HIDDENSCOPE_SCAN_PATH", "").strip()

_HS_ALLOWLIST_FILE = Path(
    os.getenv(
        "HIDDENSCOPE_ALLOWLIST_FILE",
        str(Path(__file__).parent / "hiddenscope_allowlist.json"),
    )
)


def _load_hs_allowlist():
    """Load the persisted suppression allowlist (ports/procs/networks)."""
    al = _hs.AllowList()
    if _HS_ALLOWLIST_FILE.exists():
        try:
            data = json.loads(_HS_ALLOWLIST_FILE.read_text())
            al.procs = {str(p).lower() for p in data.get("procs", [])}
            al.ports = {int(p) for p in data.get("ports", [])}
            al.url_domains = {str(d).lower() for d in data.get("url_domains", [])}
            for net_str in data.get("networks", []):
                try:
                    al.networks.append(ipaddress.ip_network(net_str, strict=False))
                except ValueError:
                    pass
        except (json.JSONDecodeError, OSError, ValueError):
            pass
    return al


def _save_hs_allowlist(al) -> None:
    """Persist the suppression allowlist to disk."""
    try:
        data = {
            "procs": sorted(al.procs),
            "ports": sorted(al.ports),
            "networks": [str(n) for n in al.networks],
            "url_domains": sorted(al.url_domains),
        }
        _HS_ALLOWLIST_FILE.write_text(json.dumps(data, indent=2) + "\n")
    except OSError as e:
        log_event(f"Failed to save security allowlist: {e}", "error")


# Known-good connection/listener snapshot (captured via POST
# /api/security/baseline); diffed on every status call once it exists.
_HS_BASELINE_FILE = Path(
    os.getenv(
        "HIDDENSCOPE_BASELINE_FILE",
        str(Path(__file__).parent / "hiddenscope_baseline.json"),
    )
)

# Background watcher: samples connections every N seconds so short-lived
# beacons that open and close between dashboard polls are still recorded.
# 0 disables it. HIDDENSCOPE_WATCH_LOG (optional) appends each alert as an
# NDJSON line.
HIDDENSCOPE_WATCH_INTERVAL = float(os.getenv("HIDDENSCOPE_WATCH_INTERVAL", "5"))
HIDDENSCOPE_WATCH_COOLDOWN = float(os.getenv("HIDDENSCOPE_WATCH_COOLDOWN", "300"))
HIDDENSCOPE_WATCH_LOG = os.getenv("HIDDENSCOPE_WATCH_LOG", "").strip()
# How long a watcher alert keeps counting toward the dashboard/Hub alert
# state before it ages out (the NDJSON log keeps it permanently).
HIDDENSCOPE_WATCH_RETENTION = float(os.getenv("HIDDENSCOPE_WATCH_RETENTION", "900"))

_watch_alerts: deque = deque(maxlen=100)
_watch_lock = threading.Lock()


def _record_watch_alert(finding_dict: dict) -> None:
    """Keep an alert in the in-memory ring and, if configured, the NDJSON log."""
    with _watch_lock:
        _watch_alerts.append((time.time(), finding_dict))
    log_event(
        f"Security watch: {finding_dict['description']} ({finding_dict['detail']})",
        "warning",
    )
    if HIDDENSCOPE_WATCH_LOG:
        try:
            with open(HIDDENSCOPE_WATCH_LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(finding_dict) + "\n")
        except OSError as e:
            log_event(f"Failed to write security watch log: {e}", "error")


_WATCH_SEEN_MAX = 5000


def _watch_tick(tracker, seen_dests: set, warmup: bool = False) -> int:
    """One watcher sample: score connections, record new at/above-threshold
    findings (deduped by the tracker's cooldown), and record the first time
    each process reaches each external IP. warmup=True fills seen_dests
    without alerting, so a restart doesn't flag every existing connection.
    Returns alerts recorded."""
    al = _load_hs_allowlist()
    threshold = _hs._sev(HIDDENSCOPE_MIN_SEVERITY)
    active, recorded = set(), 0
    for c in _hs._connections():
        f = _hs.score_connection(c, al)
        if not f:
            continue
        dest = (c.get("proc"), c.get("rip"))
        if dest not in seen_dests:
            # ponytail: in-memory only, cleared at the cap; persist if restarts matter
            if len(seen_dests) >= _WATCH_SEEN_MAX:
                seen_dests.clear()
            seen_dests.add(dest)
            if not warmup:
                first = _hs.Finding(
                    "live.first_seen",
                    "medium",
                    "First connection from this process to this external IP",
                    detail=f"PID {c.get('pid')} [{c.get('proc')}] → "
                    f"{c.get('rip')}:{c.get('rport')}",
                    source=c.get("exe") or c.get("proc") or "",
                )
                _record_watch_alert(first.to_dict())
                recorded += 1
        if _hs._sev(f.severity) < threshold:
            continue
        key = f"{c.get('proc')}|{c.get('raddr')}"
        active.add(key)
        if tracker.should_alert(key):
            _record_watch_alert(f.to_dict())
            recorded += 1
    tracker.purge(active)
    return recorded


def _security_watcher_loop() -> None:
    """Daemon loop around _watch_tick(); one bad sample never kills it."""
    tracker = _hs.AlertTracker(cooldown=HIDDENSCOPE_WATCH_COOLDOWN)
    seen_dests: set = set()
    warmup = True
    while True:
        try:
            _watch_tick(tracker, seen_dests, warmup)
            warmup = False
        except Exception as e:  # defensive: no supervisor restarts this thread
            log_event(f"Security watcher error: {e}", "error")
        time.sleep(HIDDENSCOPE_WATCH_INTERVAL)


def start_security_watcher() -> bool:
    """Start the watcher thread if hiddenscope is present and interval > 0."""
    if not HIDDENSCOPE_AVAILABLE or HIDDENSCOPE_WATCH_INTERVAL <= 0:
        return False
    _spawn("security-watcher", _security_watcher_loop)
    return True


def get_baseline_findings(al) -> list:
    """Diff current connections/listeners against the saved baseline.
    Returns [] when no baseline has been captured."""
    if not _HS_BASELINE_FILE.exists():
        return []
    return [f.to_dict() for f in _hs.baseline_diff(_HS_BASELINE_FILE, al)]


def get_security_status() -> dict:
    """
    Live security monitoring via the vendored hiddenscope scanner: scores
    every active external (non-private) connection and every listening
    socket against known C2/backdoor indicators.

    Returns:
        available: bool - False if hiddenscope_scanner.py / `ss` is missing
        findings: list[dict] - every scored finding (info severity included)
        actionable_count: int - findings at/above HIDDENSCOPE_MIN_SEVERITY
        flagged_listeners: list[dict] - listening ports matching known-bad
            port numbers (informational — a locally-run dev tool can
            legitimately use one of these ports)
        summary: dict - connection/listener counts, findings by severity
    """
    if not HIDDENSCOPE_AVAILABLE:
        return {
            "available": False,
            "findings": [],
            "actionable_count": 0,
            "flagged_listeners": [],
            "summary": {},
        }

    al = _load_hs_allowlist()
    conns = _hs._connections()
    listeners = _hs._listeners()

    findings = [
        f.to_dict() for f in (_hs.score_connection(c, al) for c in conns) if f
    ]
    # Watcher alerts catch connections that closed between dashboard polls;
    # skip ones the live snapshot above already reports.
    seen = {(f["category"], f["detail"]) for f in findings}
    cutoff = time.time() - HIDDENSCOPE_WATCH_RETENTION
    with _watch_lock:
        recent = [a for t, a in _watch_alerts if t >= cutoff]
    findings += [a for a in recent if (a["category"], a["detail"]) not in seen]
    findings += get_baseline_findings(al)

    # Cross-reference listening ports against known-bad port numbers.
    # A hit here is informational, not proof of compromise — e.g. LM Studio
    # defaults to port 1234, which hiddenscope also flags as "Common C2".
    # We annotate (not suppress) when the port matches a SysMonitor-known
    # local service so the dashboard can show "expected" vs. "unexpected".
    known_local_ports = set(_SERVICE_PORTS.values())
    flagged_listeners = []
    for l in listeners:
        port = l.get("port")
        if port in _hs.SUSPICIOUS_PORTS and port not in al.ports:
            flagged_listeners.append(
                {
                    "port": port,
                    "proc": l.get("proc"),
                    "pid": l.get("pid"),
                    "iface": l.get("iface"),
                    "label": _hs.SUSPICIOUS_PORTS[port],
                    "known_local_service": port in known_local_ports,
                }
            )

    threshold = _hs._sev(HIDDENSCOPE_MIN_SEVERITY)
    actionable = [f for f in findings if _hs._sev(f["severity"]) >= threshold]

    return {
        "available": True,
        "findings": findings,
        "actionable_count": len(actionable),
        "actionable_findings": actionable[:10],
        "flagged_listeners": flagged_listeners,
        "internal_connections": [
            {"rip": c["rip"], "rport": c["rport"], "proc": c.get("proc")}
            for c in conns
            if c.get("status") == "ESTABLISHED"
            and c.get("rip")
            and _hs.is_private(c["rip"])
            and not c["rip"].startswith(("127.", "::1"))
        ],
        "declared_ports": sorted(
            {CONFIG["port"], *al.ports}
            | {_SERVICE_PORTS[s.lower()] for s in CONFIG["services"] if s.lower() in _SERVICE_PORTS}
        ),
        "summary": {
            "total_connections": len(conns),
            "external_connections": sum(
                1 for c in conns if c.get("rip") and not _hs.is_private(c["rip"])
            ),
            "total_listeners": len(listeners),
            "findings_by_severity": {
                s: sum(1 for f in findings if f["severity"] == s) for s in _hs.SEV_LEVELS
            },
        },
    }


def run_security_scan(path: Path) -> list:
    """Run hiddenscope's static scanner (embedded secrets, reverse-shell
    patterns, suspicious source) over a fixed directory. Returns a list of
    finding dicts."""
    al = _load_hs_allowlist()
    findings = list(_hs.scan_tree(path, al=al, quiet=True))
    return [f.to_dict() for f in findings]


# ═══════════════════════════════════════════════════════════════════════════
# System Errors (journalctl)
# ═══════════════════════════════════════════════════════════════════════════
def get_system_errors(limit: int = 50) -> list:
    """Get recent error-level journal entries."""
    errors = []
    # -p err = priority error and below, --no-pager
    output = _run(
        f"journalctl -p err -n {min(limit, 200)} --no-pager -o json 2>/dev/null || "
        f"journalctl -p err -n {min(limit, 200)} --no-pager 2>/dev/null"
    )
    if not output:
        return errors
    for line in output.strip().splitlines():
        if not line:
            continue
        try:
            data = json.loads(line)
            ts_raw = data.get("__REALTIME_TIMESTAMP", "")
            # Convert microseconds timestamp to readable
            if ts_raw and ts_raw.isdigit():
                ts_usec = int(ts_raw)
                ts = datetime.fromtimestamp(ts_usec / 1_000_000).strftime("%H:%M:%S")
            else:
                ts = ""
            errors.append(
                {
                    "ts": ts,
                    "unit": data.get(
                        "_SYSTEMD_UNIT", data.get("SYSLOG_IDENTIFIER", "system")
                    ),
                    "msg": data.get("MESSAGE", ""),
                    "priority": data.get("PRIORITY", "3"),
                }
            )
        except json.JSONDecodeError:
            # Plain text fallback
            if line.strip():
                errors.append(
                    {
                        "ts": "",
                        "unit": "system",
                        "msg": line.strip(),
                        "priority": "3",
                    }
                )
    return errors


# ═══════════════════════════════════════════════════════════════════════════
# Event Log (in-memory ring buffer)
# ═══════════════════════════════════════════════════════════════════════════
_log_lock = threading.Lock()
_event_log = []
LOG_MAX = 200


def log_event(msg: str, level: str = "info"):
    """Append an event to the in-memory log."""
    with _log_lock:
        _event_log.append(
            {
                "ts": datetime.now().strftime("%H:%M:%S"),
                "msg": msg,
                "level": level,
            }
        )
        if len(_event_log) > LOG_MAX:
            del _event_log[: len(_event_log) - LOG_MAX]


def get_log(limit: int = 100) -> list:
    with _log_lock:
        return list(_event_log[-limit:])


# ═══════════════════════════════════════════════════════════════════════════
# Background thread registry (for /healthz)
# ═══════════════════════════════════════════════════════════════════════════
_bg_threads: dict = {}


def _spawn(name: str, target) -> None:
    """Start a daemon thread and register it so /healthz can check liveness."""
    t = threading.Thread(target=target, daemon=True, name=name)
    t.start()
    _bg_threads[name] = t


# ═══════════════════════════════════════════════════════════════════════════
# Docker (read-only, opt-in)
# ═══════════════════════════════════════════════════════════════════════════
class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection over a unix socket (stdlib only)."""

    def __init__(self, path: str, timeout: float = 3.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._sock_path)


_HEALTH_RE = re.compile(r"\((healthy|unhealthy|health: starting)\)")


def _docker_list(sock_path: str) -> list:
    """GET /containers/json?all=1 from one daemon (the only call made).

    Raises:
        OSError / ValueError / http.client.HTTPException on failure.
    """
    conn = _UnixHTTPConnection(sock_path)
    try:
        conn.request("GET", "/containers/json?all=1")
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError(f"Docker API returned HTTP {resp.status}")
        return json.loads(resp.read())
    finally:
        conn.close()


def get_containers() -> dict:
    """Container state per configured Docker daemon.

    Returns:
        {"enabled": bool, "daemons": [{"socket", "available", "error",
        "containers": [{"name","image","state","status","health"}]}]}.
        A daemon that cannot be reached is reported, never raised.
    """
    daemons = []
    for sock in CONFIG["docker_sockets"]:
        entry = {"socket": sock, "available": False, "error": None, "containers": []}
        try:
            for c in _docker_list(sock):
                status = c.get("Status", "")
                m = _HEALTH_RE.search(status)
                entry["containers"].append(
                    {
                        "name": (c.get("Names") or ["?"])[0].lstrip("/"),
                        "image": c.get("Image", ""),
                        "state": c.get("State", "unknown"),
                        "status": status,
                        "health": m.group(1).replace("health: ", "") if m else None,
                    }
                )
            entry["available"] = True
        except (OSError, ValueError, http.client.HTTPException) as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
        daemons.append(entry)
    return {"enabled": bool(CONFIG["docker_sockets"]), "daemons": daemons}


# ═══════════════════════════════════════════════════════════════════════════
# Outbound Alerting
# ═══════════════════════════════════════════════════════════════════════════
_alert_lock = threading.Lock()
_alert_active: dict = {}  # rule_id -> {"severity","message"} while firing
_alert_streak: dict = {}  # rule_id -> (consecutive_bad_samples)
_alert_history: deque = deque(maxlen=200)


def _collect_alert_conditions() -> dict:
    """Evaluate every alert rule against live metrics.

    Returns:
        Mapping of rule_id to (severity, message) for each rule that is
        currently violated. Rules whose data source is unavailable are
        omitted, so a failed read never looks like a recovery.
    """
    bad: dict = {}
    temp = get_temperature_status()
    if temp.get("level") in ("warning", "critical", "throttling"):
        sev = "warning" if temp["level"] == "warning" else "critical"
        bad["cpu_temp"] = (sev, temp.get("message") or f"CPU temperature {temp['level']}")

    for d in get_storage():
        if d["percent"] >= CONFIG["alert_disk_percent"]:
            bad[f"disk:{d['mount']}"] = (
                "warning",
                f"Disk {d['mount']} at {d['percent']}% ({d['avail_mb']} MB free)",
            )

    for name, health in get_disk_health()["disks"].items():
        rules = (f"disk_failing:{name}", f"disk_wear:{name}")
        if not health["available"]:
            # A failed or standby read must not report a firing rule as recovered.
            with _alert_lock:
                for rule in rules:
                    if rule in _alert_active:
                        info = _alert_active[rule]
                        bad[rule] = (info["severity"], info["message"])
            continue
        for rule, severity, problems in zip(
            rules, ("critical", "warning"), _disk_health_problems(health)
        ):
            if problems:
                bad[rule] = (severity, f"Disk {name}: {'; '.join(problems)}")

    limit_gb = CONFIG["alert_disk_write_gb_day"]
    if limit_gb > 0 and _history_enabled():
        # Sampled every tick so a rate is ready when the rule first fires.
        writers = ", ".join(
            f"{w['name']} (pid {w['pid']}) {w['write_bps'] / 1e6:.1f} MB/s"
            for w in get_top_writers(_writers_alert_prev, 3)
        )
        try:
            for name, written in get_disk_written_24h().items():
                if written >= limit_gb * 1e9:
                    bad[f"disk_writes:{name}"] = (
                        "warning",
                        f"Disk {name} wrote {written / 1e9:.0f} GB in the last 24h"
                        + (f". Top writers now (all disks): {writers}" if writers else ""),
                    )
        except sqlite3.Error as exc:
            log_event(f"Disk write check failed: {exc}", "warning")
            # Omitting a firing rule would report it as recovered.
            with _alert_lock:
                for rule, info in _alert_active.items():
                    if rule.startswith("disk_writes:"):
                        bad[rule] = (info["severity"], info["message"])

    gpu = get_gpu()
    for g in gpu["gpus"]:
        if g["temp_c"] is not None and g["temp_c"] >= CONFIG["alert_gpu_temp_c"]:
            bad[f"gpu_temp:{g['index']}"] = (
                "critical",
                f"GPU {g['index']} ({g['name']}) at {g['temp_c']:.0f}°C",
            )
        if g["mem_percent"] is not None and g["mem_percent"] >= CONFIG["alert_vram_percent"]:
            bad[f"vram:{g['index']}"] = (
                "warning",
                f"GPU {g['index']} VRAM at {g['mem_percent']:.0f}%",
            )

    for svc in get_critical_services_status():
        name = svc.get("name") or svc.get("service") or str(svc)
        bad[f"service:{name}"] = ("critical", f"Critical service down: {name}")

    if CONFIG["docker_sockets"]:
        for d in get_containers()["daemons"]:
            for c in d["containers"]:
                if c["state"] == "restarting" or c["health"] == "unhealthy":
                    bad[f"container:{c['name']}"] = (
                        "warning",
                        f"Container {c['name']} is {c['health'] or c['state']}",
                    )

    if HIDDENSCOPE_AVAILABLE:
        sec = get_security_status()
        if sec.get("available") and sec.get("actionable_count", 0) > 0:
            bad["security"] = (
                "critical",
                f"{sec['actionable_count']} actionable security finding(s)",
            )
    return bad


def _send_alert(event: str, rule: str, severity: str, message: str, actions: str = "") -> None:
    """Deliver one alert to every configured destination (best effort).

    Failures are logged to the event log and swallowed: an unreachable
    receiver must never stall the sampler or crash the agent.
    """
    host = socket.gethostname()
    payload = {
        "event": event,
        "rule": rule,
        "severity": severity,
        "host": host,
        "message": message,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }
    url = CONFIG["alert_webhook_url"]
    if url:
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        except Exception as exc:  # noqa: BLE001 - delivery is best effort
            log_event(f"Alert webhook delivery failed for {rule}: {exc}", "warning")
    ntfy = CONFIG["alert_ntfy_url"]
    if ntfy:
        recovered = event.endswith("_recovered")
        prio = "default" if recovered else ("urgent" if severity == "critical" else "high")
        try:
            req = urllib.request.Request(
                ntfy,
                data=message.encode(),
                headers={
                    **(
                        {"Authorization": f"Bearer {CONFIG['alert_ntfy_token']}"}
                        if CONFIG["alert_ntfy_token"]
                        else {}
                    ),
                    # HTTP headers must be latin-1; keep the title ASCII-safe.
                    "Title": f"{host}: {'recovered' if recovered else severity}".encode(
                        "ascii", "replace"
                    ).decode(),
                    "Priority": prio,
                    "Tags": "white_check_mark" if recovered else "warning",
                    **({"Actions": actions} if actions else {}),
                },
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        except Exception as exc:  # noqa: BLE001
            log_event(f"Alert ntfy delivery failed for {rule}: {exc}", "warning")


def _alert_tick(bad: dict) -> list:
    """Advance the alert state machine one sample.

    A rule fires after CONFIG["alert_confirm_samples"] consecutive bad
    samples (debounce) and recovers on the first clean sample. Notifies
    once per transition, not every sample.

    Args:
        bad: Output of _collect_alert_conditions().

    Returns:
        The list of (event, rule) transitions emitted this tick.
    """
    need = max(1, CONFIG["alert_confirm_samples"])
    fired = []
    with _alert_lock:
        for rule, (sev, msg) in bad.items():
            _alert_streak[rule] = _alert_streak.get(rule, 0) + 1
            if rule not in _alert_active and _alert_streak[rule] >= need:
                _alert_active[rule] = {"severity": sev, "message": msg}
                fired.append(("alert", rule, sev, msg))
        for rule in [r for r in _alert_active if r not in bad]:
            info = _alert_active.pop(rule)
            fired.append(("alert_recovered", rule, info["severity"], f"Recovered: {info['message']}"))
        for rule in [r for r in _alert_streak if r not in bad]:
            del _alert_streak[rule]
        for event, rule, sev, msg in fired:
            _alert_history.append(
                {"ts": time.time(), "event": event, "rule": rule, "severity": sev, "message": msg}
            )
    for event, rule, sev, msg in fired:
        log_event(f"ALERT {event}: {msg}", "error" if event == "alert" else "success")
        _send_alert(event, rule, sev, msg)
    return [(e, r) for e, r, _, _ in fired]


def _alert_loop() -> None:
    """Background sampler: evaluate rules every alert_interval seconds."""
    while True:
        try:
            _alert_tick(_collect_alert_conditions())
        except Exception as exc:  # noqa: BLE001 - the loop must never die
            log_event(f"Alert sampler error: {exc}", "warning")
        time.sleep(max(5.0, CONFIG["alert_interval"]))


def start_alerting() -> bool:
    """Start the alert sampler if a destination is configured."""
    if not (CONFIG["alert_webhook_url"] or CONFIG["alert_ntfy_url"]):
        return False
    if CONFIG["alert_interval"] <= 0:
        return False
    _spawn("alert-sampler", _alert_loop)
    return True


# ═══════════════════════════════════════════════════════════════════════════
# Metrics History (SQLite)
# ═══════════════════════════════════════════════════════════════════════════
_HISTORY_RANGES = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
_HISTORY_MAX_POINTS = 500
_history_lock = threading.Lock()
_NET_SKIP = re.compile(r"^(veth|br-|docker|virbr|lo$)")


def _history_enabled() -> bool:
    return bool(CONFIG["history_db"])


def _history_conn() -> sqlite3.Connection:
    """Open the history DB, creating the schema on first use."""
    conn = sqlite3.connect(CONFIG["history_db"], timeout=5)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS samples ("
        "ts INTEGER NOT NULL, metric TEXT NOT NULL, value REAL NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_samples_metric_ts ON samples(metric, ts)")
    return conn


def _collect_history_sample() -> dict:
    """Gather one flat {metric: value} snapshot from the live getters.

    Sources that are unavailable (no GPU, no disks) simply contribute no
    keys. Rate metrics use the same differential samplers as the dashboard.
    """
    m: dict = {}
    m["cpu_percent"] = float(get_cpu_usage()["usage"])
    temp = get_cpu_temperature()
    if temp:
        m["cpu_temp_c"] = float(temp)
    m["mem_percent"] = float(get_memory()["percent"])
    for d in get_storage():
        m[f"disk_used_percent:{d['mount']}"] = float(d["percent"])
    rates = get_network()["rates"]
    m["net_rx_bps"] = float(sum(r["rx_rate"] for n, r in rates.items() if not _NET_SKIP.match(n)))
    m["net_tx_bps"] = float(sum(r["tx_rate"] for n, r in rates.items() if not _NET_SKIP.match(n)))
    for name, d in get_disk_io()["disks"].items():
        m[f"disk_busy_percent:{name}"] = d["busy_percent"]
        m[f"disk_read_bps:{name}"] = float(d["read_bps"])
        m[f"disk_write_bps:{name}"] = float(d["write_bps"])
    # Cumulative, because the *_bps rates only cover the time since any caller's last poll.
    for name, c in _parse_diskstats(_read_file("/proc/diskstats")).items():
        m[f"disk_written_bytes:{name}"] = float(c["write_sectors"] * _SECTOR_BYTES)
    for g in get_gpu()["gpus"]:
        i = g["index"]
        for key, val in (
            ("gpu_util_percent", g["util_percent"]),
            ("gpu_vram_percent", g["mem_percent"]),
            ("gpu_temp_c", g["temp_c"]),
            ("gpu_power_w", g["power_w"]),
        ):
            if val is not None:
                m[f"{key}:{i}"] = float(val)
    return m


def _history_record(sample: dict, now: float | None = None) -> int:
    """Write one sample (one row per metric). Returns rows written."""
    ts = int(now if now is not None else time.time())
    rows = [(ts, k, v) for k, v in sample.items()]
    with _history_lock, _history_conn() as conn:
        conn.executemany("INSERT INTO samples (ts, metric, value) VALUES (?, ?, ?)", rows)
    return len(rows)


def _history_prune(now: float | None = None) -> int:
    """Delete samples older than history_days. Returns rows removed."""
    cutoff = int((now if now is not None else time.time()) - CONFIG["history_days"] * 86400)
    with _history_lock, _history_conn() as conn:
        return conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,)).rowcount


def get_history(metric: str, range_key: str = "1h", now: float | None = None) -> dict:
    """Return a downsampled series for one metric.

    Args:
        metric: Exact metric name (see get_history_metrics()).
        range_key: One of _HISTORY_RANGES.
        now: Override the current time (tests).

    Returns:
        {"metric", "range", "points": [[ts, avg_value], ...]} with at most
        _HISTORY_MAX_POINTS points, averaged per time bucket.

    Raises:
        ValueError: range_key is not a supported range.
    """
    if range_key not in _HISTORY_RANGES:
        raise ValueError(f"range must be one of {sorted(_HISTORY_RANGES)}")
    span = _HISTORY_RANGES[range_key]
    end = int(now if now is not None else time.time())
    bucket = max(1, span // _HISTORY_MAX_POINTS)
    with _history_lock, _history_conn() as conn:
        rows = conn.execute(
            "SELECT (ts / ?) * ? AS b, AVG(value) FROM samples "
            "WHERE metric = ? AND ts >= ? GROUP BY b ORDER BY b",
            (bucket, bucket, metric, end - span),
        ).fetchall()
    return {"metric": metric, "range": range_key, "points": [[b, round(v, 2)] for b, v in rows]}


def get_disk_written_24h(now: float | None = None) -> dict:
    """Bytes written per disk over the last 24 hours of recorded history.

    Args:
        now: Override the current time (tests).

    Returns:
        Mapping of disk name to bytes. A counter that went backwards (reboot
        or replug) restarted from zero, so its new value is counted.
    """
    since = int(now if now is not None else time.time()) - 86400
    with _history_lock, _history_conn() as conn:
        # ";" sorts right after ":", so this is an indexed prefix match.
        rows = conn.execute(
            "SELECT metric, value FROM samples "
            "WHERE metric >= ? AND metric < ? AND ts >= ? ORDER BY metric, ts",
            ("disk_written_bytes:", "disk_written_bytes;", since),
        ).fetchall()
    written: dict = {}
    prev: dict = {}
    for metric, value in rows:
        name = metric.split(":", 1)[1]
        if name in prev:
            delta = value - prev[name] if value >= prev[name] else value
            written[name] = written.get(name, 0) + delta
        prev[name] = value
    return written


def get_history_metrics() -> list:
    """List metric names that have recorded samples."""
    with _history_lock, _history_conn() as conn:
        return [r[0] for r in conn.execute("SELECT DISTINCT metric FROM samples ORDER BY metric")]


def _history_loop() -> None:
    """Background sampler: record every history_interval, prune hourly."""
    last_prune = 0.0
    while True:
        try:
            _history_record(_collect_history_sample())
            if time.time() - last_prune > 3600:
                _history_prune()
                last_prune = time.time()
        except Exception as exc:  # noqa: BLE001 - the loop must never die
            log_event(f"History sampler error: {exc}", "warning")
        time.sleep(max(5.0, CONFIG["history_interval"]))


def start_history() -> bool:
    """Start the history sampler if a DB path is configured."""
    if not _history_enabled() or CONFIG["history_interval"] <= 0:
        return False
    try:
        _history_conn().close()
    except (sqlite3.Error, OSError) as exc:
        log_event(f"History disabled — cannot open {CONFIG['history_db']}: {exc}", "warning")
        return False
    _spawn("history-sampler", _history_loop)
    return True


# ═══════════════════════════════════════════════════════════════════════════
# Threat Detection (log-driven; see threat_detect.py)
# ═══════════════════════════════════════════════════════════════════════════
_THREAT_RANGES = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
_threat_lock = threading.Lock()
_threat_engine = None
_threat_tailers: dict = {}
_threat_feed: deque = deque(maxlen=5000)  # events pushed by in-process hooks
_threat_notified: deque = deque()  # timestamps of recent notifications
_blocker = None
_approval_key: bytes = b""
_threat_state: dict = {
    "started": False,
    "learning": True,
    "learning_ends": 0.0,
    "last_poll": 0.0,
    "events_seen": 0,
    "suppressed": 0,
    "problems": [],
}


def _threat_enabled() -> bool:
    return bool(THREAT_AVAILABLE and CONFIG["threat_enabled"] and CONFIG["history_db"])


def _threat_push_login_fail(ip: str) -> None:
    """Feed a dashboard/API auth failure into the detector (non-blocking)."""
    if not _threat_enabled():
        return
    norm = _td.normalize_ip(ip or "")
    if norm:
        _threat_feed.append(
            _td.LogEvent(
                ts=time.time(), source="sysmon", kind="login_fail", ip=norm, user="(api)"
            )
        )


def _threat_init() -> None:
    """Create the engine: load baseline, resolve learning window, backfill ssh."""
    global _threat_engine
    conn = _td.open_db(CONFIG["history_db"])
    try:
        learning, ends = _td.learning_state(conn, CONFIG["threat_learning_days"])
        baseline = _td.load_baseline(conn)
    finally:
        conn.close()
    engine = _td.ThreatEngine(
        baseline=baseline,
        allowlist=_td.parse_networks(CONFIG["threat_allowlist"]),
        learning=learning,
    )
    state_dir = _td.resolve_state_dir(CONFIG["history_db"])
    cursor = state_dir / "sshd.cursor"
    problems: list = []
    # First run (no cursor): seed the baseline from 30 days of history.
    for ev in _td.read_journal_sshd(
        str(cursor), backfill=not cursor.exists(), errors=problems
    ):
        engine.ingest(ev, seed=True)
    conn = _td.open_db(CONFIG["history_db"])
    try:
        _td.save_baseline(conn, engine.baseline)
    finally:
        conn.close()
    _threat_tailers.clear()
    for path in CONFIG["threat_access_logs"]:
        _threat_tailers[path] = _td.FileTailer(path)
    _blocker_init(engine, state_dir)
    with _threat_lock:
        _threat_engine = engine
        _threat_state.update(
            started=True,
            learning=learning,
            learning_ends=ends,
            problems=problems,
        )


def _blocker_init(engine, state_dir) -> None:
    """Create the BlockManager for the configured mode (never raises)."""
    global _blocker, _approval_key
    mode = CONFIG["block_mode"]
    if mode not in _ib.MODES:
        log_event(f"Unknown SYSMONITOR_BLOCK_MODE '{mode}' — blocker off", "warning")
        mode = "off"
    settings = _ib.Settings(
        mode=mode,
        helper=CONFIG["block_helper"],
        max_active=CONFIG["block_max_active"],
        max_per_hour=CONFIG["block_max_per_hour"],
        allowlist=_td.parse_networks(CONFIG["threat_allowlist"]),
    )
    if (
        mode in ("manual", "auto")
        and _ib.count_allowlist_entries(settings.allowlist) == 0
    ):
        log_event(
            f"IP blocker is in '{mode}' mode with an EMPTY allowlist: add your own "
            "public address(es) and DNS resolvers to /etc/sys-monitor/block-allowlist "
            "(or SYSMONITOR_THREAT_ALLOWLIST) so they can never be blocked",
            "warning",
        )
    _blocker = _ib.BlockManager(
        CONFIG["history_db"],
        settings,
        known_ips=lambda: set(engine.baseline.ips),
        log=log_event,
    )
    try:
        _approval_key = _ib.load_or_create_secret(state_dir / "approval.key")
        _blocker.init_helper()
    except (OSError, _ib.BlockRefused) as exc:
        log_event(f"IP blocker init problem: {exc}", "warning")


def _approval_action(ip: str) -> str:
    """ntfy 'Actions' header value for a one-tap signed Block button."""
    if not (CONFIG["public_url"] and _approval_key):
        return ""
    exp = int(time.time()) + _ib.APPROVAL_TTL
    sig = _ib.sign_approval(_approval_key, ip, exp)
    url = f"{CONFIG['public_url']}/api/blocks/approve?ip={ip}&exp={exp}&sig={sig}"
    return f"http, Block {ip}, {url}, method=POST, clear=true"


def _threat_collect_events() -> list:
    """Gather new events from every source, oldest first."""
    events: list = []
    problems: list = []
    cursor = _td.resolve_state_dir(CONFIG["history_db"]) / "sshd.cursor"
    events += _td.read_journal_sshd(str(cursor), errors=problems)
    for path, tailer in _threat_tailers.items():
        for line in tailer.read_new():
            ev = _td.parse_access_line(line, source=Path(path).parent.name or "web")
            if ev:
                events.append(ev)
    while _threat_feed:
        events.append(_threat_feed.popleft())
    events.sort(key=lambda e: e.ts)
    with _threat_lock:
        _threat_state["problems"] = problems
    return events


def _threat_notify(f, decision: dict | None = None) -> None:
    """Send a warning/critical finding, capped per hour to avoid floods."""
    if f.severity == "info":
        return
    decision = decision or {}
    message, actions = f.message, ""
    act = decision.get("action")
    if act == "blocked":
        message += f" — BLOCKED for {decision['ttl'] // 3600}h"
    elif act == "would_block":
        message += " — would block (dry-run)"
    elif act == "proposed" and f.blockable and CONFIG["block_mode"] in ("manual", "auto"):
        actions = _approval_action(f.ip)
    now = time.time()
    with _threat_lock:
        while _threat_notified and now - _threat_notified[0] > 3600:
            _threat_notified.popleft()
        if len(_threat_notified) >= CONFIG["threat_notify_per_hour"]:
            _threat_state["suppressed"] += 1
            return
        _threat_notified.append(now)
    _send_alert(
        "threat", f"threat:{f.detector}:{f.ip or f.user}", f.severity, message, actions=actions
    )


def _threat_poll_once() -> list:
    """One detection cycle. Returns the findings produced."""
    if _threat_engine is None:
        return []
    events = _threat_collect_events()
    findings: list = []
    with _threat_lock:
        for ev in events:
            findings += _threat_engine.ingest(ev)
        _threat_state["events_seen"] += len(events)
        _threat_state["last_poll"] = time.time()
        if _threat_state["learning"] and time.time() >= _threat_state["learning_ends"]:
            _threat_state["learning"] = False
            _threat_engine.learning = False
            logins_changed = True
        else:
            logins_changed = False
    if events or findings or logins_changed:
        conn = _td.open_db(CONFIG["history_db"])
        try:
            for f in findings:
                _td.record_finding(conn, f)
            if any(e.kind == "login_ok" for e in events):
                _td.save_baseline(conn, _threat_engine.baseline)
        finally:
            conn.close()
    for f in findings:
        decision = {}
        if _blocker is not None and f.blockable:
            try:
                decision = _blocker.handle_finding(f)
            except Exception as exc:  # noqa: BLE001 - never lose the alert
                log_event(f"Blocker error for {f.ip}: {exc}", "warning")
        f.extra["block"] = decision
        log_event(
            f"THREAT [{f.severity}] {f.message}"
            + (f" [{decision['action']}]" if decision.get("action", "none") != "none" else ""),
            "error" if f.severity == "critical" else "warning",
        )
        _threat_notify(f, decision)
    return findings


def _threat_loop() -> None:
    """Background poller; prunes old findings hourly."""
    last_prune = 0.0
    while True:
        try:
            _threat_poll_once()
            if time.time() - last_prune > 3600:
                conn = _td.open_db(CONFIG["history_db"])
                try:
                    _td.prune_findings(conn, CONFIG["threat_retention_days"])
                finally:
                    conn.close()
                last_prune = time.time()
        except Exception as exc:  # noqa: BLE001 - the loop must never die
            log_event(f"Threat detector error: {exc}", "warning")
        time.sleep(max(2.0, CONFIG["threat_interval"]))


def start_threat_detection() -> bool:
    """Start the detector thread if enabled and storage is available."""
    if not _threat_enabled() or CONFIG["threat_interval"] <= 0:
        return False
    try:
        _threat_init()
    except (sqlite3.Error, OSError) as exc:
        log_event(f"Threat detection disabled — init failed: {exc}", "warning")
        return False
    _spawn("threat-detector", _threat_loop)
    return True


def get_threats(range_key: str = "24h", ip: str = "", min_severity: str = "info", limit: int = 200) -> dict:
    """Findings, top offenders and engine status for the dashboard/API.

    Raises:
        ValueError: If range_key or min_severity is not recognised.
    """
    if range_key not in _THREAT_RANGES:
        raise ValueError(f"range must be one of {sorted(_THREAT_RANGES)}")
    if min_severity not in ("info", "warning", "critical"):
        raise ValueError("severity must be info, warning or critical")
    since = time.time() - _THREAT_RANGES[range_key]
    conn = _td.open_db(CONFIG["history_db"])
    try:
        findings = _td.query_findings(conn, since, ip, min_severity, limit)
        top = _td.top_offenders(conn, since)
    finally:
        conn.close()
    with _threat_lock:
        status = {k: _threat_state[k] for k in _threat_state}
    return {
        "enabled": True,
        "status": status,
        "range": range_key,
        "findings": findings,
        "top_offenders": top,
    }


# ═══════════════════════════════════════════════════════════════════════════
# API Routes
# ═══════════════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return render_template("index.html", config=CONFIG, boot=_BOOT_INFO, version=VERSION)


@app.route("/api/ping")
def api_ping():
    """Health check for connection-lost detection."""
    return jsonify({"ok": True, "ts": time.time()})


@app.route("/api/boot")
@require_auth
def api_boot():
    """Static boot-time hardware detection info."""
    return jsonify(_BOOT_INFO)


@app.route("/api/status")
@require_auth
def api_status():
    """Primary polling endpoint — fast-changing metrics."""
    net = get_network()
    temp_status = get_temperature_status()
    power_status = get_power_status()
    return jsonify(
        {
            "cpu": get_cpu_usage(),
            "temperature": get_cpu_temperature(),
            "temperature_status": temp_status,
            "power_status": power_status,
            "memory": get_memory(),
            "uptime": get_uptime(),
            "network_rates": net["rates"],
            "timestamp": time.time(),
        }
    )


@app.route("/api/storage")
@require_auth
def api_storage():
    return jsonify(get_storage())


@app.route("/api/network")
@require_auth
def api_network():
    return jsonify(get_network())


@app.route("/healthz")
def healthz():
    """Unauthenticated liveness + background-thread check for supervisors.

    Returns 200 when every started background thread (history, alerting,
    security watcher) is alive, 503 with the dead ones listed otherwise.
    """
    dead = sorted(n for n, t in _bg_threads.items() if not t.is_alive())
    body = {"ok": not dead, "threads": sorted(_bg_threads), "dead": dead}
    return jsonify(body), (200 if not dead else 503)


@app.route("/api/containers")
@require_auth
def api_containers():
    return jsonify(get_containers())


@app.route("/api/alerts")
@require_auth
def api_alerts():
    """Currently-firing alerts plus recent transition history (newest first)."""
    with _alert_lock:
        active = [{"rule": r, **i} for r, i in _alert_active.items()]
        history = list(_alert_history)[::-1]
    return jsonify(
        {
            "enabled": bool(CONFIG["alert_webhook_url"] or CONFIG["alert_ntfy_url"]),
            "active": active,
            "history": history,
        }
    )


@app.route("/api/threats")
@require_auth
def api_threats():
    """Threat findings: ?range=1h|6h|24h|7d|30d&ip=&severity=&limit=."""
    if not _threat_enabled():
        return jsonify({"enabled": False, "findings": [], "top_offenders": []})
    try:
        limit = int(request.args.get("limit", "200"))
        return jsonify(
            get_threats(
                request.args.get("range", "24h"),
                request.args.get("ip", ""),
                request.args.get("severity", "info"),
                limit,
            )
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


def _blocker_or_503():
    if not (_threat_enabled() and _blocker is not None):
        abort(503, description="IP blocker unavailable (threat detection disabled)")
    return _blocker


@app.route("/api/blocks")
@require_auth
def api_blocks():
    """Blocker mode, active blocks and recent decisions (incl. dry-run)."""
    if not (_threat_enabled() and _blocker is not None):
        return jsonify({"enabled": False, "mode": "off", "active": [], "history": []})
    return jsonify(
        {
            "enabled": _blocker.s.mode != "off",
            "mode": _blocker.s.mode,
            "active": _blocker.active(),
            "history": _blocker.history(
                max(1, min(request.args.get("limit", 50, type=int), 500))
            ),
        }
    )


@app.route("/api/blocks", methods=["POST"])
@require_strict_auth
@require_config_auth
def api_blocks_add():
    """Operator block: JSON {ip, reason?, ttl?, force?}. Public IPs only."""
    mgr = _blocker_or_503()
    body = request.get_json(silent=True) or {}
    try:
        ttl = int(body["ttl"]) if body.get("ttl") else None
        res = mgr.block(
            str(body.get("ip", "")),
            str(body.get("reason") or "operator block"),
            source="manual",
            ttl=ttl,
            force=bool(body.get("force")),
        )
    except (ValueError, _ib.BlockRefused) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify({"success": True, **res})


@app.route("/api/blocks/<path:ip>", methods=["DELETE"])
@require_strict_auth
@require_config_auth
def api_blocks_remove(ip):
    """Unblock one address (allowed in every mode so blocks can always be undone)."""
    mgr = _blocker_or_503()
    try:
        return jsonify({"success": True, **mgr.unblock(ip, by=f"api:{_client_ip()}")})
    except _ib.BlockRefused as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/blocks/flush", methods=["POST"])
@require_strict_auth
@require_config_auth
def api_blocks_flush():
    """Remove every block."""
    mgr = _blocker_or_503()
    try:
        return jsonify({"success": True, "removed": mgr.flush(by=f"api:{_client_ip()}")})
    except _ib.BlockRefused as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/quarantine")
@require_auth
def api_quarantine():
    """Outbound-quarantine state: {available, active, until, remaining}."""
    if not (_threat_enabled() and _blocker is not None):
        return jsonify({"available": False, "active": False})
    return jsonify(_blocker.quarantine_status())


@app.route("/api/quarantine", methods=["POST"])
@require_strict_auth
@require_config_auth
def api_quarantine_start():
    """Cut outbound internet: JSON {confirm: "QUARANTINE", minutes?: 1-60}.

    Manual only. LAN, loopback and SSH replies stay up; auto-reverts.
    """
    mgr = _blocker_or_503()
    body = request.get_json(silent=True) or {}
    if body.get("confirm") != _ib.QUARANTINE_CONFIRM:
        return (
            jsonify({"success": False, "error": f'send {{"confirm": "{_ib.QUARANTINE_CONFIRM}"}}'}),
            400,
        )
    try:
        minutes = int(body["minutes"]) if body.get("minutes") else None
        # Notify first: the alert path (local ntfy) still works, a remote webhook won't.
        _send_alert(
            "quarantine", "quarantine", "critical",
            f"Outbound internet quarantine requested from {_client_ip()}",
        )
        return jsonify({"success": True, **mgr.quarantine_start(minutes, by=f"api:{_client_ip()}")})
    except (ValueError, _ib.BlockRefused) as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/quarantine", methods=["DELETE"])
@require_strict_auth
@require_config_auth
def api_quarantine_release():
    """Restore outbound internet immediately."""
    mgr = _blocker_or_503()
    try:
        return jsonify({"success": True, **mgr.quarantine_release(by=f"api:{_client_ip()}")})
    except _ib.BlockRefused as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/blocks/approve", methods=["POST"])
def api_blocks_approve():
    """One-tap approval from a notification: signed, single-IP, expiring.

    Deliberately not behind the bearer token — the HMAC signature is the
    credential, and it only authorizes blocking the one address it names.
    """
    mgr = _blocker_or_503()
    client = _client_ip()
    if _auth_locked_out(client):
        abort(429, description="Too many failed attempts")
    ip = request.args.get("ip", "")
    sig = request.args.get("sig", "")
    try:
        exp = int(request.args.get("exp", "0"))
    except ValueError:
        abort(400, description="bad expiry")
    if not _approval_key or not _ib.verify_approval(_approval_key, ip, exp, sig):
        # Unauthenticated route: cap the attacker-controlled text and count the
        # failure toward the same per-IP lockout as bad bearer tokens.
        _auth_record_failure(client)
        log_event(f"Invalid/expired block approval for {ip[:64]!r} from {client}", "warning")
        abort(403, description="invalid or expired approval")
    try:
        res = mgr.block(ip, "operator approval via notification", source="manual")
    except _ib.BlockRefused as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify({"success": True, **res})


@app.route("/api/history")
@require_auth
def api_history():
    """Downsampled history for one metric: ?metric=<name>&range=1h|6h|24h|7d."""
    if not _history_enabled():
        return jsonify({"enabled": False, "points": []})
    metric = request.args.get("metric", "")
    if not metric:
        return jsonify({"enabled": True, "metrics": get_history_metrics()})
    try:
        data = get_history(metric, request.args.get("range", "1h"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"enabled": True, **data})


@app.route("/api/diskio")
@require_auth
def api_diskio():
    return jsonify(get_disk_io())


@app.route("/api/disk-health")
@require_auth
def api_disk_health():
    return jsonify(get_disk_health())


@app.route("/api/disk-writers")
@require_auth
def api_disk_writers():
    return jsonify(get_top_writers(_writers_api_prev))


@app.route("/api/gpu")
@require_auth
def api_gpu():
    return jsonify(get_gpu())


@app.route("/api/processes")
@require_auth
def api_processes():
    limit = request.args.get("limit", 12, type=int)
    return jsonify(get_top_processes(limit=min(limit, 50)))


@app.route("/api/processes/<int:pid>", methods=["DELETE"])
@require_auth
def api_kill_process(pid):
    sig = request.args.get("signal", 15, type=int)
    result = kill_process(pid, sig)
    if result["success"]:
        log_event(f"Killed PID {pid} (signal {sig})", "warning")
    return jsonify(result), 200 if result["success"] else 400


@app.route("/api/services")
@require_auth
def api_services():
    return jsonify(get_services())


@app.route("/api/services-with-ports")
@require_auth
def api_services_with_ports():
    """Return services merged with port information."""
    return jsonify(get_services_with_ports())


@app.route("/api/services/<name>/<action>", methods=["POST"])
@require_auth
def api_service_control(name, action):
    result = control_service(name, action)
    level = "success" if result["success"] else "error"
    log_event(
        f"Service {action}: {name} — {'OK' if result['success'] else result.get('error','failed')}",
        level,
    )
    return jsonify(result), 200 if result["success"] else 400


# ── Service List CRUD ──
@app.route("/api/services/config", methods=["GET"])
@require_auth
def api_services_config():
    """Return the raw list of configured service names."""
    return jsonify(CONFIG["services"])


@app.route("/api/services/config", methods=["POST"])
@require_auth
@require_config_auth
def api_services_add():
    """Add a service to the monitored list."""
    data = request.get_json(silent=True) or {}
    name = data.get("name", "").strip()
    if not name:
        return jsonify({"success": False, "error": "Service name required"}), 400
    if not re.fullmatch(r"[a-zA-Z0-9@._:-]+", name):
        return jsonify({"success": False, "error": "Invalid service name"}), 400
    if name in CONFIG["services"]:
        return jsonify({"success": False, "error": f"'{name}' already monitored"}), 409
    CONFIG["services"].append(name)
    _save_services()
    log_event(f"Service added to monitor list: {name}", "success")
    return (
        jsonify({"success": True, "service": name, "services": CONFIG["services"]}),
        201,
    )


@app.route("/api/services/config/<svc>", methods=["DELETE"])
@require_auth
@require_config_auth
def api_services_remove(svc):
    """Remove a service from the monitored list."""
    if svc not in CONFIG["services"]:
        return jsonify({"success": False, "error": f"'{svc}' not in list"}), 404
    CONFIG["services"].remove(svc)
    _save_services()
    log_event(f"Service removed from monitor list: {svc}", "warning")
    return jsonify({"success": True, "service": svc, "services": CONFIG["services"]})


@app.route("/api/services/config/<svc>", methods=["PUT"])
@require_auth
@require_config_auth
def api_services_rename(svc):
    """Rename/replace a service entry in the monitored list."""
    data = request.get_json(silent=True) or {}
    new_name = data.get("name", "").strip()
    if not new_name:
        return jsonify({"success": False, "error": "New name required"}), 400
    if not re.fullmatch(r"[a-zA-Z0-9@._:-]+", new_name):
        return jsonify({"success": False, "error": "Invalid service name"}), 400
    if svc not in CONFIG["services"]:
        return jsonify({"success": False, "error": f"'{svc}' not in list"}), 404
    if new_name in CONFIG["services"]:
        return jsonify({"success": False, "error": f"'{new_name}' already exists"}), 409
    idx = CONFIG["services"].index(svc)
    CONFIG["services"][idx] = new_name
    _save_services()
    log_event(f"Service renamed: {svc} -> {new_name}", "success")
    return jsonify(
        {"success": True, "old": svc, "new": new_name, "services": CONFIG["services"]}
    )


@app.route("/api/power/<action>", methods=["POST"])
@require_auth
def api_power(action):
    if action not in ("reboot", "shutdown"):
        return jsonify({"success": False, "error": "Invalid action"}), 400
    log_event(f"Power: {action} initiated", "warning")
    result = system_power(action)
    return jsonify(result)


@app.route("/api/logs")
@require_auth
def api_logs():
    limit = request.args.get("limit", 100, type=int)
    include_system = request.args.get("system", "false").lower() == "true"
    events = get_log(limit)
    if include_system:
        system_errors = get_system_errors(limit)
        # Merge and sort by timestamp
        combined = events + [
            {"ts": e["ts"], "msg": f"[{e['unit']}] {e['msg']}", "level": "error"}
            for e in system_errors
            if e.get("msg")
        ]
        # Sort by timestamp (events have HH:MM:SS format)
        combined.sort(key=lambda x: x.get("ts", ""))
        return jsonify(combined[-limit:])
    return jsonify(events)


@app.route("/api/ports")
@require_auth
def api_ports():
    """Return all listening TCP/UDP ports in the well-known + registered range."""
    return jsonify(get_open_ports())


@app.route("/api/llm")
@require_auth
def api_llm():
    """
    Detect common local-LLM ports (Ollama, llama.cpp, vLLM, LM Studio,
    text-generation-webui, and more) among currently listening ports, and
    report whether each one is actively serving a model — and which.
    """
    return jsonify(get_llm_services())


@app.route("/api/agent-wiring")
@require_auth
def api_agent_wiring():
    """Per-agent gateway wiring on this host — which model each agentic CLI
    (Claude Code, OpenCode, Pi, Hermes, Aider, cc-platform) points at, and
    whether that alias resolves — via cc-configure-agent."""
    return jsonify(get_agent_wiring())


@app.route("/api/security")
@require_auth
def api_security():
    """
    Live security status via the vendored hiddenscope scanner: suspicious
    external connections, flagged listening ports, and severity summary.
    Reports {"available": false} if hiddenscope_scanner.py isn't present.
    """
    return jsonify(get_security_status())


@app.route("/api/security/allowlist", methods=["GET"])
@require_auth
def api_security_allowlist_get():
    """Return the current security allowlist (suppressed ports/procs/networks)."""
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"procs": [], "ports": [], "networks": [], "url_domains": []})
    al = _load_hs_allowlist()
    return jsonify(
        {
            "procs": sorted(al.procs),
            "ports": sorted(al.ports),
            "networks": [str(n) for n in al.networks],
            "url_domains": sorted(al.url_domains),
        }
    )


@app.route("/api/security/allowlist", methods=["POST"])
@require_auth
def api_security_allowlist_add():
    """
    Add an entry to the security allowlist to suppress future findings for
    a known-safe port, process name, or IP/CIDR — e.g. a locally-run dev
    tool that happens to use a port hiddenscope flags as suspicious.
    """
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"success": False, "error": "hiddenscope not available"}), 400
    data = request.get_json(silent=True) or {}
    al = _load_hs_allowlist()
    added = []

    if data.get("port") not in (None, ""):
        try:
            port = int(data["port"])
            al.ports.add(port)
            added.append(f"port {port}")
        except (ValueError, TypeError):
            return jsonify({"success": False, "error": "invalid port"}), 400

    if data.get("proc"):
        proc = str(data["proc"]).strip().lower()
        al.procs.add(proc)
        added.append(f"proc {proc}")

    if data.get("network"):
        try:
            net = ipaddress.ip_network(str(data["network"]).strip(), strict=False)
            al.networks.append(net)
            added.append(f"network {net}")
        except ValueError:
            return jsonify({"success": False, "error": "invalid IP/CIDR"}), 400

    if not added:
        return (
            jsonify({"success": False, "error": "provide port, proc, or network"}),
            400,
        )

    _save_hs_allowlist(al)
    log_event(f"Security allowlist: added {', '.join(added)}", "info")
    return jsonify({"success": True, "added": added}), 201


@app.route("/api/security/allowlist", methods=["DELETE"])
@require_auth
def api_security_allowlist_remove():
    """Remove an entry (port, proc, or network) from the security allowlist."""
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"success": False, "error": "hiddenscope not available"}), 400
    data = request.get_json(silent=True) or {}
    al = _load_hs_allowlist()
    removed = []

    if data.get("port") not in (None, ""):
        try:
            port = int(data["port"])
            if port in al.ports:
                al.ports.discard(port)
                removed.append(f"port {port}")
        except (ValueError, TypeError):
            pass

    if data.get("proc"):
        proc = str(data["proc"]).strip().lower()
        if proc in al.procs:
            al.procs.discard(proc)
            removed.append(f"proc {proc}")

    if data.get("network"):
        net_str = str(data["network"]).strip()
        before = len(al.networks)
        al.networks = [n for n in al.networks if str(n) != net_str]
        if len(al.networks) < before:
            removed.append(f"network {net_str}")

    if not removed:
        return jsonify({"success": False, "error": "entry not found"}), 404

    _save_hs_allowlist(al)
    log_event(f"Security allowlist: removed {', '.join(removed)}", "warning")
    return jsonify({"success": True, "removed": removed})


@app.route("/api/security/baseline", methods=["GET"])
@require_auth
def api_security_baseline_get():
    """Report whether a baseline exists, and when/where it was captured."""
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"success": False, "error": "hiddenscope not available"}), 400
    if not _HS_BASELINE_FILE.exists():
        return jsonify({"captured": False})
    try:
        snap = json.loads(_HS_BASELINE_FILE.read_text())
    except (OSError, ValueError) as e:
        return jsonify({"captured": False, "error": f"unreadable baseline: {e}"}), 500
    return jsonify({"captured": True, "captured_at": snap.get("captured")})


@app.route("/api/security/baseline", methods=["POST"])
@require_auth
def api_security_baseline_capture():
    """Snapshot current connections/listeners as the known-good baseline.
    Later /api/security calls report anything new since this moment."""
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"success": False, "error": "hiddenscope not available"}), 400
    try:
        snap = _hs.baseline_capture(_HS_BASELINE_FILE)
    except OSError as e:
        log_event(f"Security baseline capture failed: {e}", "error")
        return jsonify({"success": False, "error": str(e)}), 500
    log_event(
        f"Security baseline captured: {len(snap['connections'])} connection(s), "
        f"{len(snap['listeners'])} listener(s)",
        "info",
    )
    return jsonify({"success": True, "captured_at": snap["captured"]})


@app.route("/api/security/scan", methods=["POST"])
@require_auth
def api_security_scan():
    """
    Run an on-demand static scan (embedded secrets, reverse-shell patterns)
    over a fixed, server-configured directory (HIDDENSCOPE_SCAN_PATH). The
    path is never taken from the request — only a server operator can
    choose what gets scanned, since accepting an arbitrary filesystem path
    from the web UI would be a path-traversal / resource-exhaustion risk.
    """
    if not HIDDENSCOPE_AVAILABLE:
        return jsonify({"success": False, "error": "hiddenscope not available"}), 400
    if not HIDDENSCOPE_SCAN_PATH:
        return (
            jsonify(
                {
                    "success": False,
                    "error": "HIDDENSCOPE_SCAN_PATH is not configured on this node",
                }
            ),
            400,
        )
    path = Path(HIDDENSCOPE_SCAN_PATH)
    if not path.exists():
        return jsonify({"success": False, "error": f"scan path not found: {path}"}), 400
    try:
        findings = run_security_scan(path)
    except Exception as e:  # defensive: never let a scan crash the node agent
        log_event(f"Security scan failed: {e}", "error")
        return jsonify({"success": False, "error": str(e)}), 500
    level = "warning" if findings else "success"
    log_event(f"Security scan of {path}: {len(findings)} finding(s)", level)
    return jsonify({"success": True, "path": str(path), "findings": findings})


@app.route("/api/system-health")
@require_auth
def api_system_health():
    """Return system health status: critical services and stability checks."""
    critical_services = get_critical_services_status()
    stability = get_system_stability()
    return jsonify(
        {
            "stable": stability["stable"],
            "issues": stability["issues"],
            "critical_services_failed": critical_services,
            "all_critical_ok": len(critical_services) == 0,
        }
    )


@app.route("/api/system-errors")
@require_auth
def api_system_errors():
    """Return recent error-level journal entries."""
    limit = request.args.get("limit", 50, type=int)
    return jsonify(get_system_errors(limit))


# ═══════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    info = detect_system()

    # Seed the CPU differential sampler
    _parse_proc_stat()
    time.sleep(0.1)

    marker = "RASPBERRY PI" if info["is_raspberry_pi"] else "LINUX"

    log_event("SysMonitor starting...")
    log_event(f"Platform: {marker} — {info['model']}")
    if info["soc"]:
        log_event(f"SoC: {info['soc']} | Arch: {info['architecture']}")
    log_event(f"Hostname: {info['hostname']} | Kernel: {info['kernel']}")
    log_event(f"CPU: {info['cpu_model']} | Arch: {info['architecture']}")
    log_event(f"OS: {info['os']}")
    log_event(f"Services configured: {len(CONFIG['services'])}")
    log_event(
        f"Security monitoring (hiddenscope): "
        f"{'ENABLED — min severity ' + HIDDENSCOPE_MIN_SEVERITY if HIDDENSCOPE_AVAILABLE else 'UNAVAILABLE (hiddenscope_scanner.py not found)'}"
    )
    if start_security_watcher():
        log_event(f"Security watcher: every {HIDDENSCOPE_WATCH_INTERVAL:g}s")
    if start_history():
        log_event(f"Metrics history: {CONFIG['history_db']} every {CONFIG['history_interval']:g}s, keep {CONFIG['history_days']:g}d")
    if start_alerting():
        log_event(f"Outbound alerting: every {CONFIG['alert_interval']:g}s")
    if start_threat_detection():
        log_event(
            f"Threat detection: every {CONFIG['threat_interval']:g}s, "
            f"learning {'ON' if _threat_state['learning'] else 'done'}"
        )
    log_event(f"Listening on http://{CONFIG['host']}:{CONFIG['port']}")
    log_event("SysMonitor ready.", "success")

    print(f"""
\033[36m╔══════════════════════════════════════════════════╗
║   Sys\033[33mMonitor\033[36m · v{VERSION}  [{marker}]{" " * max(0, 16 - len(marker))}║
║   CoreConduit Consulting Services                 ║
╠══════════════════════════════════════════════════╣\033[0m
  Device:   {info['model']}
  CPU:      {info['cpu_model']}
  SoC:      {info.get('soc') or '—'}
  Kernel:   {info['kernel']}
  OS:       {info['os']}
  Auth:     {'ENABLED' if CONFIG['auth_token'] else 'DISABLED'}
  Config token: {'ENABLED' if CONFIG['config_token'] else 'DISABLED'}
  Security: {'hiddenscope active' if HIDDENSCOPE_AVAILABLE else 'hiddenscope unavailable'}
  Services: {len(CONFIG['services'])} configured
  Listen:   http://{CONFIG['host']}:{CONFIG['port']}
\033[36m╚══════════════════════════════════════════════════╝\033[0m
""")

    app.run(host=CONFIG["host"], port=CONFIG["port"], debug=CONFIG["debug"])
