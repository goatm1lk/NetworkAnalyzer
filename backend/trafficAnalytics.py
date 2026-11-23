
import os
import time
import threading
from collections import defaultdict
from dotenv import load_dotenv
import pymysql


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
        packet_id, captured_at, iface, proto, transport, length = row

        # Normalize timestamps to one-second windows.
        window_start = captured_at.replace(microsecond=0)

        # MySQL unique keys handle NULL differently, so normalize
        # missing transport protocols to a regular string.
        transport = transport or "Other"

        key = (window_start, iface, proto, transport)

        aggregates[key]["packets"] += 1
        aggregates[key]["bytes"] += length

    insert_sql = """
        INSERT INTO traffic_stats
            (window_start, iface, proto, transport, packets, bytes)
        VALUES (%s, %s, %s, %s, %s, %s)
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
            totals["packets"],
            totals["bytes"],
        )
        for (window_start, iface, proto, transport), totals
        in aggregates.items()
    ]

    with conn.cursor() as cursor:
        if values:
            cursor.executemany(insert_sql, values)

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
                               transport, length
                        FROM packets
                        WHERE id > %s
                        ORDER BY id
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
                    continue

            except Exception as e:
                print(f"[ERROR] Analytics worker error: {e}")

                if conn:
                    try:
                        conn.rollback()
                    except Exception:
                        pass

                if stop_event.wait(2):
                    continue

    finally:
        if conn:
            conn.close()

        print("[STOP] Traffic analytics worker stopped.")
