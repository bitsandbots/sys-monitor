"""Tests for disk write volume, top writers and drive health."""
import json
import sqlite3

import pytest

import sys_monitor

GB = 1e9
KEY = "disk_written_bytes:HARNESS_sda"


@pytest.fixture(autouse=True)
def history_db(tmp_path):
    sys_monitor.CONFIG["history_db"] = str(tmp_path / "HARNESS_metrics.db")
    sys_monitor.CONFIG["alert_disk_write_gb_day"] = 100


@pytest.fixture
def quiet_host(monkeypatch):
    monkeypatch.setattr(sys_monitor, "get_temperature_status", lambda: {"level": "normal"})
    monkeypatch.setattr(sys_monitor, "get_storage", lambda: [])
    monkeypatch.setattr(sys_monitor, "get_gpu", lambda: {"gpus": []})
    monkeypatch.setattr(sys_monitor, "get_critical_services_status", lambda: [])
    monkeypatch.setattr(sys_monitor, "HIDDENSCOPE_AVAILABLE", False)
    monkeypatch.setattr(sys_monitor, "get_top_writers", lambda prev, limit=10: [])


def _record(*values, start=100_000):
    for i, v in enumerate(values):
        sys_monitor._history_record({KEY: v, "cpu_percent": 1.0}, now=start + i * 60)


def test_written_sums_deltas_across_counter_reset():
    _record(500 * GB, 510 * GB, 3 * GB, 5 * GB)
    assert sys_monitor.get_disk_written_24h(now=100_200) == {"HARNESS_sda": 15 * GB}


def test_written_ignores_samples_older_than_24h():
    _record(0, start=1000)
    _record(900 * GB, 901 * GB)
    assert sys_monitor.get_disk_written_24h(now=100_100) == {"HARNESS_sda": 1 * GB}


def test_sample_records_whole_disks_only(monkeypatch):
    rows = "".join(
        f"8 0 {n} 1 0 8 0 1 0 2048 0 0 5 0\n" for n in ("sda", "sda1", "zram0", "dm-0")
    )
    real = sys_monitor._read_file
    monkeypatch.setattr(
        sys_monitor,
        "_read_file",
        lambda p, default="": rows if p == "/proc/diskstats" else real(p, default),
    )
    s = sys_monitor._collect_history_sample()
    got = {k: v for k, v in s.items() if k.startswith("disk_written_bytes:")}
    assert got == {"disk_written_bytes:sda": 2048 * 512}


@pytest.mark.parametrize("limit, fires", [(100, True), (200, False), (0, False)])
def test_alert_threshold(monkeypatch, quiet_host, limit, fires):
    monkeypatch.setattr(sys_monitor, "get_disk_written_24h", lambda: {"HARNESS_sda": 150 * GB})
    sys_monitor.CONFIG["alert_disk_write_gb_day"] = limit
    assert ("disk_writes:HARNESS_sda" in sys_monitor._collect_alert_conditions()) is fires


def test_db_error_does_not_recover_a_firing_alert(monkeypatch, quiet_host):
    def boom():
        raise sqlite3.OperationalError("HARNESS locked")

    monkeypatch.setattr(sys_monitor, "get_disk_written_24h", boom)
    monkeypatch.setattr(
        sys_monitor,
        "_alert_active",
        {"disk_writes:HARNESS_sda": {"severity": "warning", "message": "HARNESS"}},
    )
    assert sys_monitor._collect_alert_conditions() == {
        "disk_writes:HARNESS_sda": ("warning", "HARNESS")
    }


def test_top_writers_deltas_pid_reuse_and_unreadable(monkeypatch):
    files = {}

    def proc(pid, written, start="100"):
        files[f"/proc/{pid}/io"] = f"write_bytes: {written}\ncancelled_write_bytes: 9"
        files[f"/proc/{pid}/stat"] = f"{pid} (HARNESS a) b) " + " ".join(["S"] + ["0"] * 18 + [start])
        files[f"/proc/{pid}/comm"] = f"HARNESS_{pid}"

    clock = iter([1000.0, 1010.0])
    monkeypatch.setattr(sys_monitor.time, "time", lambda: next(clock))
    monkeypatch.setattr(sys_monitor.os, "listdir", lambda p: ["1", "2", "3", "4", "self"])
    monkeypatch.setattr(sys_monitor, "_read_file", lambda p, default="": files.get(p, default))
    prev: dict = {}
    for pid in (1, 2, 3):  # pid 4 has no readable io
        proc(pid, 1000)
    assert sys_monitor.get_top_writers(prev) == []
    proc(1, 6000)
    proc(2, 91000)
    proc(3, 50000, start="200")  # PID reused by a new process
    assert sys_monitor.get_top_writers(prev) == [
        {"pid": 2, "name": "HARNESS_2", "write_bps": 9000},
        {"pid": 1, "name": "HARNESS_1", "write_bps": 500},
    ]


def test_alert_message_names_writers(monkeypatch, quiet_host):
    monkeypatch.setattr(sys_monitor, "get_disk_written_24h", lambda: {"HARNESS_sda": 150 * GB})
    monkeypatch.setattr(
        sys_monitor,
        "get_top_writers",
        lambda prev, limit=10: [{"pid": 7, "name": "HARNESS_db", "write_bps": 2_000_000}],
    )
    msg = sys_monitor._collect_alert_conditions()["disk_writes:HARNESS_sda"][1]
    assert "HARNESS_db (pid 7) 2.0 MB/s" in msg


def test_disk_writers_route(node_client):
    assert isinstance(node_client.get("/api/disk-writers").get_json(), list)


# Trimmed from real smartctl 7.5 NVMe output.
HARNESS_SMART = {
    "model_name": "HARNESS_nvme",
    "smart_status": {"passed": True},
    "nvme_smart_health_information_log": {
        "critical_warning": 0,
        "data_units_written": 47026282,
        "media_errors": 0,
    },
    "spare_available": {"current_percent": 100, "threshold_percent": 10},
    "endurance_used": {"current_percent": 1},
    "power_on_time": {"hours": 686},
}


def test_smart_nvme_fields(monkeypatch):
    monkeypatch.setattr(sys_monitor, "_run", lambda cmd, timeout=5: json.dumps(HARNESS_SMART))
    h = sys_monitor._smart_health("nvme0n1")
    assert (h["percent_used"], h["written_tb"], h["gb_per_power_on_day"]) == (1, 24.08, 842)
    assert sys_monitor._disk_health_problems(h) == ([], [])


@pytest.mark.parametrize(
    "output, reason",
    [
        ("", "not installed"),
        ('{"smartctl": {"messages": [{"string": "HARNESS Permission denied"}]}}', "denied"),
    ],
)
def test_smart_unavailable(monkeypatch, output, reason):
    monkeypatch.setattr(sys_monitor, "_run", lambda cmd, timeout=5: output)
    h = sys_monitor._smart_health("sda")
    assert h["available"] is False and reason in h["reason"]


@pytest.mark.parametrize(
    "life, pre_eol, expected",
    [("0x02 0x09", "0x02", (True, 90, 2)), ("", "", (False, None, None))],
)
def test_emmc(monkeypatch, life, pre_eol, expected):
    monkeypatch.setattr(
        sys_monitor,
        "_read_file",
        lambda p, default="": life if p.endswith("life_time") else pre_eol,
    )
    h = sys_monitor._emmc_health("mmcblk0")
    assert (h["available"], h.get("percent_used"), h.get("pre_eol")) == expected


def test_health_alerts_and_unreadable_disk_stays_firing(monkeypatch, quiet_host):
    sys_monitor.CONFIG["history_db"] = ""
    bad_disk = {"available": True, "passed": False, "percent_used": 85, "media_errors": 3}
    disks = {"HARNESS_sda": bad_disk, "HARNESS_sdb": {"available": False, "reason": "standby"}}
    monkeypatch.setattr(sys_monitor, "get_disk_health", lambda: {"disks": disks})
    monkeypatch.setattr(
        sys_monitor,
        "_alert_active",
        {"disk_wear:HARNESS_sdb": {"severity": "warning", "message": "HARNESS"}},
    )
    bad = sys_monitor._collect_alert_conditions()
    assert set(bad) == {
        "disk_failing:HARNESS_sda",
        "disk_wear:HARNESS_sda",
        "disk_wear:HARNESS_sdb",
    }


def test_disk_health_is_cached_and_served(monkeypatch, node_client):
    calls = []
    monkeypatch.setattr(sys_monitor, "_health_cache", {"time": 0.0, "disks": {}})
    monkeypatch.setattr(sys_monitor, "_parse_diskstats", lambda text: {"nvme0n1": {}})
    monkeypatch.setattr(sys_monitor, "_smart_health", lambda n: calls.append(n) or {"available": True})
    for _ in range(2):
        body = node_client.get("/api/disk-health").get_json()
    assert body == {"disks": {"nvme0n1": {"available": True, "problems": []}}}
    assert calls == ["nvme0n1"]


def test_smartctl_74_nvme_wear_and_spare_come_from_the_nvme_log(monkeypatch):
    log = {"percentage_used": 85, "available_spare": 5, "available_spare_threshold": 10}
    out = json.dumps({"nvme_smart_health_information_log": log})
    monkeypatch.setattr(sys_monitor, "_run", lambda *a, **k: out)
    h = sys_monitor._smart_health("nvme0n1")
    assert (h["percent_used"], h["available_spare"], h["spare_threshold"]) == (85, 5, 10)
    assert all(sys_monitor._disk_health_problems(h))  # both failing and wearing
