
import os
import time
import threading
from collections import defaultdict
from dotenv import load_dotenv
import pymysql
from dashboard import invalidate_host_destination_cache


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

CONSUMER_NAME = "traffic_analytics"
BATCH_SIZE = 5000
POLL_INTERVAL = 1.0


def process_batch(conn, rows, last_packet_id):
    """
    Aggregate a batch of packet records and persist the results.

    The aggregate updates and processing cursor are committed
    in the same transaction to prevent duplicate processing.
    """

    aggregates = defaultdict(lambda: {"packets": 0, "bytes": 0})

    for row in rows:
        packet_id, captured_at, iface, proto, transport, length, vlan_id, src, dst = row

        window_start = captured_at.replace(microsecond=0)

        transport = transport or "Other"
        vlan_id = vlan_id or 0

        key = (window_start, iface, proto, transport, vlan_id)

        aggregates[key]["packets"] += 1
        aggregates[key]["bytes"] += length

    host_aggregates = defaultdict(
        lambda: {"packets": 0, "bytes": 0, "last_seen": None}
    )
    for row in rows:
        _, captured_at, iface, _, _, length, _, src, dst = row
        bucket = captured_at.replace(second=0, microsecond=0)
        for ip in (src, dst):
            if not ip or not ip.startswith("192.168."):
                continue
            key = (bucket, iface, ip)
            totals = host_aggregates[key]
            totals["packets"] += 1
            totals["bytes"] += int(length or 0)
            if totals["last_seen"] is None or captured_at > totals["last_seen"]:
                totals["last_seen"] = captured_at

    host_remote_aggregates = defaultdict(
        lambda: {"packets": 0, "bytes": 0, "last_seen": None}
    )
    affected_host_keys = set()
    for row in rows:
        _, captured_at, iface, _, _, length, _, src, dst = row
        bucket = captured_at.replace(second=0, microsecond=0)
        if src and src.startswith("192.168.") and dst and src != dst:
            key = (bucket, iface, src, dst)
            totals = host_remote_aggregates[key]
            totals["packets"] += 1
            totals["bytes"] += int(length or 0)
            totals["last_seen"] = max(totals["last_seen"] or captured_at, captured_at)
            affected_host_keys.add((iface, src))
        if dst and dst.startswith("192.168.") and src and src != dst:
            key = (bucket, iface, dst, src)
            totals = host_remote_aggregates[key]
            totals["packets"] += 1
            totals["bytes"] += int(length or 0)
            totals["last_seen"] = max(totals["last_seen"] or captured_at, captured_at)
            affected_host_keys.add((iface, dst))

    host_remote_insert_sql = """
        INSERT INTO host_remote_ip_stats
            (bucket_start, iface, host_ip, remote_ip, packet_count, bytes_total, last_seen)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE
            packet_count = packet_count + VALUES(packet_count),
            bytes_total = bytes_total + VALUES(bytes_total),
            last_seen = GREATEST(last_seen, VALUES(last_seen))
    """
    host_remote_values = [
        (bucket, iface, host_ip, remote_ip, totals["packets"], totals["bytes"], totals["last_seen"])
        for (bucket, iface, host_ip, remote_ip), totals in host_remote_aggregates.items()
    ]

    host_insert_sql = """
        INSERT INTO host_traffic_stats
            (window_start, iface, ip_address, packet_count, bytes_total, last_seen)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE
            packet_count = packet_count + VALUES(packet_count),
            bytes_total = bytes_total + VALUES(bytes_total),
            last_seen = GREATEST(last_seen, VALUES(last_seen))
    """
    host_values = [
        (bucket, iface, ip, totals["packets"], totals["bytes"], totals["last_seen"])
        for (bucket, iface, ip), totals in host_aggregates.items()
    ]

    insert_sql = """
        INSERT INTO traffic_stats
            (window_start, iface, proto, transport, vlan_id, packets, bytes)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE
            packets = packets + VALUES(packets),
            bytes = bytes + VALUES(bytes)
    """

    values = [
        (
            window_start,
            iface,
            proto,
            transport,
            vlan_id,
            totals["packets"],
            totals["bytes"],
        )
        for (
            window_start,
            iface,
            proto,
            transport,
            vlan_id,
        ), totals in aggregates.items()
    ]

    with conn.cursor() as cursor:
        if values:
            cursor.executemany(insert_sql, values)
        if host_values:
            cursor.executemany(host_insert_sql, host_values)
        if host_remote_values:
            cursor.executemany(host_remote_insert_sql, host_remote_values)

        cursor.execute(
            """
            UPDATE analytics_state
            SET last_packet_id = %s,
                updated_at = UTC_TIMESTAMP(6)
            WHERE consumer = %s
            """,
            (last_packet_id, CONSUMER_NAME),
        )

    conn.commit()
    invalidate_host_destination_cache(affected_host_keys)


def run_analytics(stop_event):
    print("[INIT] Traffic analytics worker started.")

    conn = None

    try:
        while True:
            try:
                if conn is None:
                    conn = pymysql.connect(**DB_CONFIG)

                with conn.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT IGNORE INTO analytics_state
                            (consumer, last_packet_id, updated_at)
                        VALUES (%s, 0, UTC_TIMESTAMP(6))
                        """,
                        (CONSUMER_NAME,),
                    )
                    conn.commit()

                    cursor.execute(
                        """
                        SELECT last_packet_id
                        FROM analytics_state
                        WHERE consumer = %s
                        """,
                        (CONSUMER_NAME,),
                    )
                    last_packet_id = cursor.fetchone()[0]

                    cursor.execute(
                        """
                        SELECT id, captured_at, iface, proto,
                        transport, length, vlan_id, src, dst
                        FROM packets
                        WHERE id > %s
                        ORDER BY id ASC
                        LIMIT %s
                        """,
                        (last_packet_id, BATCH_SIZE),
                    )

                    rows = cursor.fetchall()

                if rows:
                    newest_id = rows[-1][0]

                    process_batch(conn, rows, newest_id)

                    print(
                        f"[ANALYTICS] Processed {len(rows)} packets "
                        f"(through ID {newest_id})"
                    )

                else:
                    if stop_event.is_set():
                        break

                    stop_event.wait(POLL_INTERVAL)

            except pymysql.MySQLError as e:
                print(f"[ERROR] Analytics database error: {e}")

                if conn:
                    try:
                        conn.rollback()
                        conn.close()
                    except Exception:
                        pass

                conn = None

                if stop_event.wait(2):
                    # Retry once more before exiting so pending
                    # packets aren't abandoned during normal shutdown.
                    break

            except Exception as e:
                print(f"[ERROR] Analytics worker error: {e}")

                if conn:
                    try:
                        conn.rollback()
                    except Exception:
                        pass

                if stop_event.wait(2):
                    break

    finally:
        if conn:
            conn.close()

        print("[STOP] Traffic analytics worker stopped.")
