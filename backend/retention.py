"""Chunked MySQL retention for packet, DNS, and aggregate history."""

import os
import threading
import time

import pymysql
from dotenv import load_dotenv

load_dotenv()

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "network_capture"),
    "charset": "utf8mb4",
    "autocommit": False,
}

PACKET_RETENTION_DAYS = max(1, int(os.getenv("PACKET_RETENTION_DAYS", "3")))
DNS_RETENTION_DAYS = max(1, int(os.getenv("DNS_RETENTION_DAYS", "3")))
STATS_RETENTION_DAYS = max(1, int(os.getenv("STATS_RETENTION_DAYS", "3")))
RETENTION_INTERVAL_SECONDS = max(
    3600, int(os.getenv("RETENTION_INTERVAL_SECONDS", str(24 * 60 * 60)))
)
DELETE_BATCH_SIZE = max(1000, min(100000, int(os.getenv("RETENTION_BATCH_SIZE", "50000"))))
BATCH_PAUSE_SECONDS = 0.05

# Table and timestamp names are constants, never user-supplied SQL.
RETENTION_TARGETS = (
    ("packets", "captured_at", PACKET_RETENTION_DAYS),
    ("dns_observations", "observed_at", DNS_RETENTION_DAYS),
    ("dns_records", "last_seen", DNS_RETENTION_DAYS),
    ("traffic_stats", "window_start", STATS_RETENTION_DAYS),
    ("host_traffic_stats", "window_start", STATS_RETENTION_DAYS),
    ("host_destination_stats", "window_start", STATS_RETENTION_DAYS),
)


def _delete_expired(conn, table, timestamp_column, days, stop_event=None):
    deleted_total = 0
    sql = (
        f"DELETE FROM {table} "
        f"WHERE {timestamp_column} < UTC_TIMESTAMP() - INTERVAL {days} DAY "
        f"ORDER BY {timestamp_column} ASC LIMIT {DELETE_BATCH_SIZE}"
    )

    while stop_event is None or not stop_event.is_set():
        with conn.cursor() as cursor:
            cursor.execute(sql)
            deleted = cursor.rowcount
        conn.commit()

        deleted_total += deleted
        if deleted < DELETE_BATCH_SIZE:
            break

        # Yield briefly between batches so packet inserts and dashboard reads
        # are not starved by a large cleanup backlog.
        if stop_event is not None and stop_event.wait(BATCH_PAUSE_SECONDS):
            break
        time.sleep(BATCH_PAUSE_SECONDS)

    return deleted_total


def cleanup_expired_data(stop_event=None):
    """Delete expired rows in small committed batches; return per-table counts."""
    totals = {}
    conn = pymysql.connect(**DB_CONFIG)
    try:
        for table, timestamp_column, days in RETENTION_TARGETS:
            if stop_event is not None and stop_event.is_set():
                break

            count = _delete_expired(
                conn, table, timestamp_column, days, stop_event
            )
            totals[table] = count
            if count:
                print(f"[RETENTION] Removed {count:,} expired rows from {table}.")
    finally:
        conn.close()

    return totals


def run_retention(stop_event):
    print(
        "[INIT] Retention worker started "
        f"(packets/DNS: {PACKET_RETENTION_DAYS} days, "
        f"traffic stats: {STATS_RETENTION_DAYS} days)."
    )

    while not stop_event.is_set():
        try:
            cleanup_expired_data(stop_event)
        except pymysql.MySQLError as exc:
            print(f"[RETENTION] Database cleanup failed; will retry: {exc}")
        except Exception as exc:
            print(f"[RETENTION] Cleanup error; will retry: {exc}")

        if stop_event.wait(RETENTION_INTERVAL_SECONDS):
            break

    print("[STOP] Retention worker stopped.")
