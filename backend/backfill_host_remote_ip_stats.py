"""One-time 24-hour backfill for host-to-remote-IP rollups.

Stop NetworkAnalyzer before running this script so the analytics worker does not
write concurrently. It rebuilds the rollup table from the retained raw packets.
"""
import os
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


def backfill():
    conn = pymysql.connect(**DB_CONFIG)
    started = time.monotonic()
    try:
        with conn.cursor() as cursor:
            print("[BACKFILL] Clearing host_remote_ip_stats...")
            cursor.execute("TRUNCATE TABLE host_remote_ip_stats")

            print("[BACKFILL] Aggregating retained packets from the last 24 hours...")
            cursor.execute("""
                INSERT INTO host_remote_ip_stats
                    (bucket_start, iface, host_ip, remote_ip,
                     packet_count, bytes_total, last_seen)
                SELECT
                    bucket_start,
                    iface,
                    host_ip,
                    remote_ip,
                    COUNT(*) AS packet_count,
                    SUM(packet_bytes) AS bytes_total,
                    MAX(last_seen) AS last_seen
                FROM (
                    SELECT
                        DATE_FORMAT(captured_at, '%%Y-%%m-%%d %%H:%%i:00') AS bucket_start,
                        iface,
                        src AS host_ip,
                        dst AS remote_ip,
                        length AS packet_bytes,
                        captured_at AS last_seen
                    FROM packets
                    WHERE captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
                      AND src LIKE '192.168.%%'
                      AND dst IS NOT NULL
                      AND dst <> src

                    UNION ALL

                    SELECT
                        DATE_FORMAT(captured_at, '%%Y-%%m-%%d %%H:%%i:00') AS bucket_start,
                        iface,
                        dst AS host_ip,
                        src AS remote_ip,
                        length AS packet_bytes,
                        captured_at AS last_seen
                    FROM packets
                    WHERE captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
                      AND dst LIKE '192.168.%%'
                      AND src IS NOT NULL
                      AND src <> dst
                ) AS host_remote_traffic
                GROUP BY bucket_start, iface, host_ip, remote_ip
            """)
            inserted = cursor.rowcount
        conn.commit()
        elapsed = time.monotonic() - started
        print(
            f"[BACKFILL] Completed ({inserted:,} rollup rows) "
            f"in {elapsed:.1f} seconds."
        )
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    backfill()
