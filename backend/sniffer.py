# sniffer.py
# pip install scapy pymysql
import os
import queue
import threading
import time
from datetime import datetime, timezone
from dotenv import load_dotenv
import pymysql
from scapy.all import AsyncSniffer, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from identify import identify_ip
from scapy.layers.dns import DNSQR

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
def is_local(ip):
    

BATCH_SIZE = 500          # flush when this many rows are waiting...
FLUSH_INTERVAL = 1.0      # ...or when this many seconds have passed
QUEUE_MAX = 100_000       # bounded so a slow DB can't eat all your RAM
MAX_BUFFER = 50_000       # rows kept in memory while the DB is unreachable

INSERT_SQL = """
    INSERT INTO packets
        (captured_at, iface, proto, transport, src, dst, src_port, dst_port, length, owner)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s,%s)
"""
sources = os.getenv("sources").split(',')
print(sources)
db_queue: "queue.Queue[tuple | None]" = queue.Queue(maxsize=QUEUE_MAX)
dropped = 0  # packets discarded because the queue was full


# --------------------------------------------------------------- parsing ----
def parse_packet(pkt, iface):
    """Turn a Scapy packet into a tuple matching INSERT_SQL."""
    proto, transport = "Other", None
    src = dst = sport = dport = owner = None

    if IP in pkt:
        proto, src, dst = "IPv4", pkt[IP].src, pkt[IP].dst
        # Checks if connection is inbound.
        if pkt[IP].src not in sources and pkt[IP].dst in sources:
            owner = identify_ip(pkt[IP].src)
        # Checks if connection is outbound
        elif pkt[IP].dst not in sources and pkt[IP].src in sources:
            owner = identify_ip(pkt[IP].dst)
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

    # pkt.time can be a Decimal-like type in newer Scapy, so cast to float.
    ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).replace(tzinfo=None)
    if owner is None and :
        owner = "Not Found"
    return (ts, iface[:255], proto, transport, src, dst, sport, dport, len(pkt), owner)


def make_callback(iface):
    """Each interface gets its own callback so we know where a packet came from."""
    def _on_packet(pkt):
        global dropped
        if DNSQR in pkt and b"asn.cymru.com" in pkt[DNSQR].qname:
            return
        try:
            db_queue.put_nowait(parse_packet(pkt, iface))
        except queue.Full:
            dropped += 1
        except Exception as e:
            print(f"[ERROR] Failed parsing packet on {iface}: {e}")
    return _on_packet


# ------------------------------------------------------------- DB worker ----
def _flush(conn, batch):
    """Insert the batch in one round trip. Returns the (possibly new) connection."""
    try:
        if conn is None:
            conn = pymysql.connect(**DB_CONFIG)
        else:
            conn.ping(reconnect=True)
        with conn.cursor() as cur:
            cur.executemany(INSERT_SQL, batch)
        conn.commit()
        batch.clear()
    except pymysql.MySQLError as e:
        print(f"[ERROR] DB flush failed ({len(batch)} rows buffered): {e}")
        try:
            if conn:
                conn.close()
        except Exception:
            pass
        conn = None
        time.sleep(2)  # simple backoff before retrying
        if len(batch) > MAX_BUFFER:  # drop oldest rows rather than grow forever
            del batch[: len(batch) - MAX_BUFFER]
    return conn


def database_worker():
    print("[INIT] Database worker started.")
    conn, batch, done = None, [], False
    last_flush = time.monotonic()

    while not done:
        try:
            item = db_queue.get(timeout=0.25)
            if item is None:      # shutdown sentinel
                done = True
            else:
                batch.append(item)
        except queue.Empty:
            pass

        due = time.monotonic() - last_flush >= FLUSH_INTERVAL
        if batch and (done or due or len(batch) >= BATCH_SIZE):
            conn = _flush(conn, batch)
            last_flush = time.monotonic()

    if conn:
        conn.close()
    print("[STOP] Database worker finished.")


# --------------------------------------------------------------- capture ----
def get_capture_interfaces():
    return [i for i in get_if_list() if "loop" not in i.lower()]


def start_continuous_capture(interfaces=None):
    interfaces = interfaces or get_capture_interfaces()
    print(f"[START] Capturing on: {interfaces}")

    worker = threading.Thread(target=database_worker)  # non-daemon: lets it drain on exit
    worker.start()

    # Don't capture our own MySQL traffic, or every insert generates new rows to insert.
    bpf = f"not port {DB_CONFIG['port']}"

    sniffers = []
    for iface in interfaces:
        try:
            s = AsyncSniffer(iface=iface, store=False, filter=bpf, prn=make_callback(iface))
            s.start()
            sniffers.append(s)
        except Exception as e:
            print(f"[WARN] Could not start capture on {iface}: {e}")

    try:
        while True:
            time.sleep(10)
            print(f"[STATS] queue={db_queue.qsize()} dropped={dropped}")
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Stopping sniffers...")
    finally:
        for s in sniffers:
            try:
                s.stop()
            except Exception:
                pass
        db_queue.put(None)   # tell the worker to flush what's left and exit
        worker.join()


if __name__ == "__main__":
    start_continuous_capture()