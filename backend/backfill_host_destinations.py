"""One-time backfill for the host-destination rollup (last 24 hours).

Run with NetworkAnalyzer stopped:
    cd backend && python3 backfill_host_destinations.py

The script backfills only packets already consumed by traffic_analytics, so packets
still beyond the analytics cursor will be processed normally after startup.
"""
import os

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


def backfill():
    conn = pymysql.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT last_packet_id FROM analytics_state "
                "WHERE consumer = 'traffic_analytics'"
            )
            row = cursor.fetchone()
            if not row:
                raise RuntimeError(
                    "traffic_analytics cursor not found; start NetworkAnalyzer "
                    "once to initialize analytics_state, then stop it and retry."
                )
            cursor_id = row[0]

            # Rebuild this rollup cleanly while the analytics worker is stopped.
            cursor.execute("DELETE FROM host_destination_stats")
            conn.commit()

            cursor.execute(
                """
                INSERT INTO host_destination_stats
                    (window_start, iface, host_ip, remote_ip, packet_count, last_seen)
                SELECT
                    bucket,
                    iface,
                    host_ip,
                    remote_ip,
                    COUNT(*) AS packet_count,
                    MAX(captured_at) AS last_seen
                FROM (
                    SELECT
                        CAST(DATE_FORMAT(captured_at, '%%Y-%%m-%%d %%H:%%i:00') AS DATETIME) AS bucket,
                        iface,
                        src AS host_ip,
                        dst AS remote_ip,
                        captured_at
                    FROM packets
                    WHERE id <= %s
                      AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
                      AND src LIKE '192.168.%%'
                      AND dst IS NOT NULL
                      AND src <> dst

                    UNION ALL

                    SELECT
                        CAST(DATE_FORMAT(captured_at, '%%Y-%%m-%%d %%H:%%i:00') AS DATETIME) AS bucket,
                        iface,
                        dst AS host_ip,
                        src AS remote_ip,
                        captured_at
                    FROM packets
                    WHERE id <= %s
                      AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
                      AND dst LIKE '192.168.%%'
                      AND src IS NOT NULL
                      AND src <> dst
                ) AS packet_endpoints
                GROUP BY bucket, iface, host_ip, remote_ip
                """,
                (cursor_id, cursor_id),
            )
            inserted = cursor.rowcount
        conn.commit()
        print(
            f"[BACKFILL] Rebuilt host_destination_stats with {inserted:,} "
            "aggregated rows for the last 24 hours."
        )
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    backfill()
