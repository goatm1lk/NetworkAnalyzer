
# sniffer.py
# pip install scapy pymysql python-dotenv

import os
import ipaddress
import queue
import threading
import time
from datetime import datetime, timezone
from dotenv import load_dotenv
import pymysql
from scapy.all import AsyncSniffer, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q
from scapy.layers.dns import DNS
from runtime_metrics import record_packet, record_persisted


# ---------------------------------------------------------------- config ----

load_dotenv()

DB_CONFIG = dict(
    host=os.getenv("DB_HOST", "127.0.0.1"),
    port=int(os.getenv("DB_PORT", "3306")),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "network_capture"),
    charset="utf8mb4",
    autocommit=False,
)

BATCH_SIZE = 500
FLUSH_INTERVAL = 1.0
QUEUE_MAX = 100_000
MAX_BUFFER = 50_000

INSERT_SQL = """
    INSERT INTO packets
        (captured_at, iface, proto, transport, src, dst,
         src_port, dst_port, length, owner, vlan_id, payload_hex)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
"""

db_queue: "queue.Queue[tuple | None]" = queue.Queue(maxsize=QUEUE_MAX)
DNS_BATCH_SIZE = 200
DNS_QUEUE_MAX = 20_000

DNS_INSERT_SQL = """
    INSERT INTO dns_records
        (domain, ip_address, record_type, ttl, first_seen, last_seen)
    VALUES (%s, %s, %s, %s, %s, %s)
    ON DUPLICATE KEY UPDATE
        ttl = VALUES(ttl),
        last_seen = GREATEST(last_seen, VALUES(last_seen))
"""


DNS_OBSERVATION_INSERT_SQL = """
    INSERT IGNORE INTO dns_observations
        (domain, ip_address, record_type, ttl, observed_at)
    VALUES (%s, %s, %s, %s, %s)
"""

dns_queue: "queue.Queue[tuple | None]" = queue.Queue(
    maxsize=DNS_QUEUE_MAX
)
dropped = 0
dns_dropped = 0
captured_packets = 0
dropped_lock = threading.Lock()


# --------------------------------------------------------------- parsing ----


def parse_packet(pkt, iface):
    """Turn a Scapy packet into a tuple matching INSERT_SQL."""

    proto, transport = "Other", None
    src = dst = sport = dport = None

    # Always provide a value because MySQL requires owner.
    owner = "Not Found"
    vlan_id = pkt[Dot1Q].vlan if Dot1Q in pkt else None
    if IP in pkt:
        proto, src, dst = "IPv4", pkt[IP].src, pkt[IP].dst

        # Enrichment runs in a separate worker after packet persistence.
        # Keep the capture callback limited to packet parsing and queueing.

    elif IPv6 in pkt:
        proto, src, dst = "IPv6", pkt[IPv6].src, pkt[IPv6].dst

    elif ARP in pkt:
        proto, src, dst = "ARP", pkt[ARP].psrc, pkt[ARP].pdst

    if TCP in pkt:
        transport, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport

    elif UDP in pkt:
        transport, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport

    elif ICMP in pkt:
        transport = "ICMP"

    ts = datetime.fromtimestamp(
        float(pkt.time),
        tz=timezone.utc
    ).replace(tzinfo=None)

    # Store only a small payload preview. Encrypted application traffic remains ciphertext.
    payload = b""
    if TCP in pkt:
        payload = bytes(pkt[TCP].payload)
    elif UDP in pkt:
        payload = bytes(pkt[UDP].payload)
    payload_hex = payload[:256].hex() if payload else None

    return (
        ts,
        iface[:255],
        proto,
        transport,
        src,
        dst,
        sport,
        dport,
        len(pkt),
        owner,
        vlan_id,
        payload_hex
    )

def extract_dns_records(pkt):
    """Extract A/AAAA mappings, including aliases from CNAME chains."""
    if DNS not in pkt:
        return []

    dns = pkt[DNS]
    if dns.qr != 1 or not dns.ancount:
        return []

    observed_at = datetime.fromtimestamp(
        float(pkt.time), tz=timezone.utc
    ).replace(tzinfo=None)

    def decode_name(value):
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="replace")
        return str(value).rstrip(".").lower()

    cname_targets = {}
    address_records = []

    for answer in dns.an:
        try:
            domain = decode_name(answer.rrname)
            if not domain:
                continue

            if answer.type == 5:  # CNAME
                cname_targets[domain] = decode_name(answer.rdata)
                continue

            record_type = {1: "A", 28: "AAAA"}.get(answer.type)
            if not record_type:
                continue

            raw_ip = answer.rdata
            if isinstance(raw_ip, bytes):
                raw_ip = raw_ip.decode("ascii")
            ip_address = str(ipaddress.ip_address(raw_ip))
            address_records.append((domain, ip_address, record_type, int(answer.ttl)))
        except (ValueError, TypeError, UnicodeError, AttributeError):
            continue

    records = []
    for domain, ip_address, record_type, ttl in address_records:
        aliases = {domain}
        current = domain

        # Follow aliases pointing at this record, with a hard cap to avoid loops.
        for _ in range(16):
            parents = [
                alias for alias, target in cname_targets.items()
                if target == current and alias not in aliases
            ]
            if not parents:
                break
            aliases.update(parents)
            current = parents[0]

        for mapped_domain in aliases:
            records.append((
                mapped_domain, ip_address, record_type, ttl,
                observed_at, observed_at,
            ))

    return records

def make_callback(iface):
    """Each interface gets its own callback so we know where a packet came from."""

    def _on_packet(pkt):
        global dropped, dns_dropped, captured_packets

        with dropped_lock:
            captured_packets += 1

        packet_length = len(pkt)

        try:
            for record in extract_dns_records(pkt):
                try:
                    dns_queue.put_nowait(record)
                except queue.Full:
                    with dropped_lock:
                        dns_dropped += 1

        except Exception as e:
            print(f"[ERROR] DNS extraction failed on {iface}: {e}")

        # Keep capture metrics separate from DNS queue pressure. A packet is
        # counted as queued only after its parsed row enters the packet queue.
        try:
            row = parse_packet(pkt, iface)
            db_queue.put_nowait(row)
            record_packet(iface, packet_length, queued=True)

        except queue.Full:
            with dropped_lock:
                dropped += 1
            record_packet(iface, packet_length, dropped=True)

        except Exception as e:
            print(f"[ERROR] Failed parsing packet on {iface}: {e}")
            record_packet(iface, packet_length, parse_error=True)

    return _on_packet
# ------------------------------------------------------------- DB worker ----

def _flush(conn, batch):
    """Insert the batch in one round trip. Returns the connection."""

    try:
        if conn is None:
            conn = pymysql.connect(**DB_CONFIG)
        else:
            conn.ping(reconnect=True)

        with conn.cursor() as cur:
            cur.executemany(INSERT_SQL, batch)

        conn.commit()
        record_persisted(batch)
        batch.clear()

    except pymysql.MySQLError as e:
        print(f"[ERROR] DB flush failed ({len(batch)} rows buffered): {e}")

        try:
            if conn:
                conn.close()
        except Exception:
            pass

        conn = None

        # Drop oldest buffered rows if the database remains unavailable.
        if len(batch) > MAX_BUFFER:
            del batch[:len(batch) - MAX_BUFFER]

        time.sleep(2)

    return conn


def database_worker():
    print("[INIT] Database worker started.")

    conn = None
    batch = []
    stopping = False
    shutdown_failures = 0
    last_flush = time.monotonic()

    while True:
        if not stopping:
            try:
                item = db_queue.get(timeout=0.25)

                if item is None:
                    stopping = True
                else:
                    batch.append(item)

            except queue.Empty:
                pass

        due = time.monotonic() - last_flush >= FLUSH_INTERVAL

        if batch and (
            stopping
            or due
            or len(batch) >= BATCH_SIZE
        ):
            conn = _flush(conn, batch)
            last_flush = time.monotonic()

            if stopping and batch:
                shutdown_failures += 1
                if shutdown_failures >= 5:
                    print(f"[WARN] Dropping {len(batch)} buffered packets after 5 failed shutdown flushes.")
                    batch.clear()
                continue

        if stopping and not batch:
            break

    if conn:
        conn.close()

    print("[STOP] Database worker finished.")


def _flush_dns(conn, batch):
    try:
        if conn is None:
            conn = pymysql.connect(**DB_CONFIG)
        else:
            conn.ping(reconnect=True)

        # Store the latest DNS mappings.
        with conn.cursor() as cur:
            cur.executemany(DNS_INSERT_SQL, batch)

            # Preserve each individual DNS observation.
            observation_batch = [
                (domain, ip_address, record_type, ttl, observed_at)
                for domain, ip_address, record_type, ttl, observed_at, _ in batch
            ]

            cur.executemany(
                DNS_OBSERVATION_INSERT_SQL,
                observation_batch
            )

        conn.commit()
        batch.clear()

    except pymysql.MySQLError as e:
        print(
            f"[ERROR] DNS DB flush failed "
            f"({len(batch)} rows buffered): {e}"
        )

        try:
            if conn:
                conn.close()
        except Exception:
            pass

        conn = None

        if len(batch) > MAX_BUFFER:
            del batch[:len(batch) - MAX_BUFFER]

        time.sleep(2)

    return conn


def dns_database_worker():
    print("[INIT] DNS database worker started.")

    conn = None
    batch = []
    stopping = False
    shutdown_failures = 0
    last_flush = time.monotonic()

    while True:
        if not stopping:
            try:
                item = dns_queue.get(timeout=0.25)

                if item is None:
                    stopping = True
                else:
                    batch.append(item)

            except queue.Empty:
                pass

        due = time.monotonic() - last_flush >= FLUSH_INTERVAL

        if batch and (
            stopping
            or due
            or len(batch) >= DNS_BATCH_SIZE
        ):
            conn = _flush_dns(conn, batch)
            last_flush = time.monotonic()

            if stopping and batch:
                shutdown_failures += 1
                if shutdown_failures >= 5:
                    print(f"[WARN] Dropping {len(batch)} buffered DNS rows after 5 failed shutdown flushes.")
                    batch.clear()
                continue

        if stopping and not batch:
            break

    if conn:
        conn.close()

    print("[STOP] DNS database worker finished.")
# --------------------------------------------------------------- capture ----

def get_capture_interfaces():
    """Return configured capture interfaces or discover available ones."""

    available = set(get_if_list())

    configured = [
        iface.strip()
        for iface in os.getenv("CAPTURE_INTERFACES", "").split(",")
        if iface.strip()
    ]

    if configured:
        interfaces = []

        for iface in configured:
            if iface in available:
                interfaces.append(iface)
            else:
                print(f"[WARN] Configured interface not found: {iface}")

        return interfaces

    return [
        iface
        for iface in available
        if "loop" not in iface.lower()
    ]

def start_continuous_capture(interfaces=None, stop_event=None):
    interfaces = interfaces or get_capture_interfaces()
    stop_event = stop_event or threading.Event()

    if not interfaces:
        print("[ERROR] No capture interfaces found.")
        return

    print(f"[START] Capturing on: {interfaces}")

    worker = threading.Thread(
        target=database_worker,
        name="DatabaseWorker",
        daemon=False
    )
    worker.start()
    dns_worker = threading.Thread(
    target=dns_database_worker,
    name="DNSDatabaseWorker",
    daemon=False
    )
    dns_worker.start()


    sniffers = []

    for iface in interfaces:
        try:
            sniffer = AsyncSniffer(
                iface=iface,
                store=False,
                prn=make_callback(iface)
            )

            sniffer.start()
            sniffers.append(sniffer)

            print(f"[CAPTURE] Started on {iface}")

        except Exception as e:
            print(f"[WARN] Could not start capture on {iface}: {e}")

    if not sniffers:
        print("[ERROR] No sniffers started successfully.")

        db_queue.put(None)
        dns_queue.put(None)

        worker.join()
        dns_worker.join()
        return

    try:
        while not stop_event.wait(10):
            with dropped_lock:
                dropped_count = dropped
                dns_dropped_count = dns_dropped
                captured_count = captured_packets

            print(
                f"[STATS] captured={captured_count} "
                f"packet_queue={db_queue.qsize()} "
                f"dns_queue={dns_queue.qsize()} "
                f"dropped_packets={dropped_count} "
                f"dropped_dns={dns_dropped_count}"
            )
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Stopping sniffers...")
        stop_event.set()

    finally:
        for sniffer in sniffers:
            try:
                sniffer.stop()
            except Exception as e:
                print(f"[WARN] Error stopping sniffer: {e}")

        # Blocks until the worker has room to receive the sentinel.
        # The worker continues consuming the queue, so this can complete.
        db_queue.put(None)
        dns_queue.put(None)

        worker.join()
        dns_worker.join()

        print("[SHUTDOWN] Capture stopped.")


if __name__ == "__main__":
    start_continuous_capture()
