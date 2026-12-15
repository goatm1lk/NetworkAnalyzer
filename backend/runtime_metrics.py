"""Lightweight in-process observability for packet capture and dashboard APIs.

Counters reset when NetworkAnalyzer restarts. Rolling rates use a 60-second
window; API latency percentiles use the most recent 1,000 requests per route.
"""
from collections import defaultdict, deque
from datetime import datetime, timezone
import math
import threading
import time

WINDOW_SECONDS = 60
API_SAMPLE_LIMIT = 1000

_started = time.monotonic()
_lock = threading.Lock()

_capture_totals = defaultdict(lambda: {
    "captured_packets": 0,
    "queued_packets": 0,
    "persisted_packets": 0,
    "queue_dropped_packets": 0,
    "parse_errors": 0,
    "captured_bytes": 0,
    "persisted_bytes": 0,
})
_capture_buckets = defaultdict(dict)

_api_totals = defaultdict(lambda: {
    "request_count": 0,
    "status_counts": defaultdict(int),
    "durations_ms": deque(maxlen=API_SAMPLE_LIMIT),
})


def _bucket_for(iface, second):
    buckets = _capture_buckets[iface]
    return buckets.setdefault(second, {
        "captured_packets": 0,
        "queued_packets": 0,
        "persisted_packets": 0,
        "queue_dropped_packets": 0,
        "captured_bytes": 0,
        "persisted_bytes": 0,
    })


def _prune_capture_buckets(now_second):
    cutoff = now_second - WINDOW_SECONDS + 1
    for iface, buckets in list(_capture_buckets.items()):
        for second in list(buckets):
            if second < cutoff:
                del buckets[second]
        if not buckets:
            _capture_buckets.pop(iface, None)


def record_packet(iface, packet_length, queued=False, dropped=False, parse_error=False):
    """Record one packet observed by Scapy and its enqueue outcome."""
    now_second = int(time.monotonic())
    packet_length = max(0, int(packet_length or 0))
    with _lock:
        totals = _capture_totals[iface]
        bucket = _bucket_for(iface, now_second)
        totals["captured_packets"] += 1
        totals["captured_bytes"] += packet_length
        bucket["captured_packets"] += 1
        bucket["captured_bytes"] += packet_length
        if queued:
            totals["queued_packets"] += 1
            bucket["queued_packets"] += 1
        if dropped:
            totals["queue_dropped_packets"] += 1
            bucket["queue_dropped_packets"] += 1
        if parse_error:
            totals["parse_errors"] += 1
        _prune_capture_buckets(now_second)


def record_persisted(batch):
    """Record packet rows only after their MySQL transaction commits."""
    if not batch:
        return
    now_second = int(time.monotonic())
    per_iface = defaultdict(lambda: [0, 0])
    for row in batch:
        iface = row[1]
        packet_length = max(0, int(row[8] or 0))
        per_iface[iface][0] += 1
        per_iface[iface][1] += packet_length

    with _lock:
        for iface, (count, byte_count) in per_iface.items():
            totals = _capture_totals[iface]
            totals["persisted_packets"] += count
            totals["persisted_bytes"] += byte_count
            bucket = _bucket_for(iface, now_second)
            bucket["persisted_packets"] += count
            bucket["persisted_bytes"] += byte_count
        _prune_capture_buckets(now_second)


def get_capture_metrics():
    now = time.monotonic()
    now_second = int(now)
    elapsed = min(float(WINDOW_SECONDS), max(1.0, now - _started))
    cutoff = now_second - WINDOW_SECONDS + 1

    with _lock:
        _prune_capture_buckets(now_second)
        interfaces = []
        combined = {
            key: 0 for key in (
                "captured_packets", "queued_packets", "persisted_packets",
                "queue_dropped_packets", "parse_errors", "captured_bytes",
                "persisted_bytes",
            )
        }

        for iface in sorted(_capture_totals):
            totals = dict(_capture_totals[iface])
            recent = [
                values for second, values in _capture_buckets.get(iface, {}).items()
                if second >= cutoff
            ]
            recent_captured = sum(item["captured_packets"] for item in recent)
            recent_persisted = sum(item["persisted_packets"] for item in recent)
            recent_bytes = sum(item["captured_bytes"] for item in recent)
            drop_pct = (
                totals["queue_dropped_packets"] / totals["captured_packets"] * 100
                if totals["captured_packets"] else 0.0
            )
            interfaces.append({
                "interface": iface,
                **totals,
                "captured_pps_60s": round(recent_captured / elapsed, 2),
                "persisted_pps_60s": round(recent_persisted / elapsed, 2),
                "captured_mbps_60s": round(recent_bytes * 8 / elapsed / 1_000_000, 4),
                "queue_drop_rate_percent": round(drop_pct, 4),
            })
            for key in combined:
                combined[key] += totals[key]

        combined_drop_pct = (
            combined["queue_dropped_packets"] / combined["captured_packets"] * 100
            if combined["captured_packets"] else 0.0
        )

    return {
        "window_seconds": WINDOW_SECONDS,
        "uptime_seconds": round(now - _started, 1),
        "window_elapsed_seconds": round(elapsed, 1),
        "totals": {
            **combined,
            "captured_pps_60s": round(
                sum(item["captured_pps_60s"] for item in interfaces), 2
            ),
            "persisted_pps_60s": round(
                sum(item["persisted_pps_60s"] for item in interfaces), 2
            ),
            "queue_drop_rate_percent": round(combined_drop_pct, 4),
        },
        "interfaces": interfaces,
        "notes": [
            "Counters reset when the NetworkAnalyzer process restarts.",
            "Queue drops count packets rejected by the application packet queue; NIC/kernel capture drops are not included.",
            "Persisted counts increase only after a successful MySQL commit.",
        ],
    }


def record_api_request(endpoint, duration_ms, status_code):
    """Record one API request; endpoint should not include query parameters."""
    with _lock:
        stats = _api_totals[endpoint]
        stats["request_count"] += 1
        stats["status_counts"][str(int(status_code))] += 1
        stats["durations_ms"].append(max(0.0, float(duration_ms)))


def get_api_metrics():
    with _lock:
        result = {}
        for endpoint, stats in sorted(_api_totals.items()):
            samples = sorted(stats["durations_ms"])
            sample_count = len(samples)
            if sample_count:
                p95_index = max(0, math.ceil(sample_count * 0.95) - 1)
                p50_index = max(0, math.ceil(sample_count * 0.50) - 1)
                average = sum(samples) / sample_count
                p50 = samples[p50_index]
                p95 = samples[p95_index]
                maximum = samples[-1]
            else:
                average = p50 = p95 = maximum = 0.0
            result[endpoint] = {
                "request_count": stats["request_count"],
                "sample_count": sample_count,
                "sample_limit": API_SAMPLE_LIMIT,
                "avg_ms_recent": round(average, 2),
                "p50_ms_recent": round(p50, 2),
                "p95_ms_recent": round(p95, 2),
                "max_ms_recent": round(maximum, 2),
                "status_counts": dict(stats["status_counts"]),
            }

    return {
        "uptime_seconds": round(time.monotonic() - _started, 1),
        "sample_window": f"Most recent {API_SAMPLE_LIMIT} requests per endpoint",
        "metrics_endpoint_excluded": True,
        "endpoints": result,
    }
