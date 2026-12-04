"""Read-only HTTP dashboard for NetworkAnalyzer."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import psutil
import pymysql
from dotenv import load_dotenv
import mimetypes
from pathlib import Path
from urllib.parse import urlsplit, unquote

load_dotenv()
DB_CONFIG = {
    "host": os.getenv("DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "network_capture"),
    "charset": "utf8mb4",
    "cursorclass": pymysql.cursors.DictCursor,
    "autocommit": True,
}
HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
PORT = int(os.getenv("DASHBOARD_PORT", "8080"))
INDEX_FILE = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
_previous = {}
_last_sample = None


def db_connection():
    return pymysql.connect(**DB_CONFIG)


def ensure_schema():
    """Apply small additive schema updates without touching captured data."""
    conn = db_connection()
    try:
        with conn.cursor() as cur:
            for statement, duplicate_code in (
                ("ALTER TABLE packets ADD COLUMN payload_hex TEXT NULL", 1060),
                ("ALTER TABLE dns_observations ADD INDEX idx_dns_observed_at (observed_at)", 1061),
            ):
                try:
                    cur.execute(statement)
                except pymysql.err.OperationalError as exc:
                    if exc.args[0] != duplicate_code:
                        raise
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_enrichment (
                    ip_address VARCHAR(45) NOT NULL PRIMARY KEY,
                    asn INT UNSIGNED NULL,
                    organization VARCHAR(255) NULL,
                    country_code CHAR(2) NULL,
                    country VARCHAR(100) NULL,
                    region VARCHAR(100) NULL,
                    city VARCHAR(100) NULL,
                    reverse_dns VARCHAR(253) NULL,
                    status VARCHAR(16) NOT NULL DEFAULT 'pending',
                    error VARCHAR(255) NULL,
                    last_checked DATETIME(6) NULL,
                    KEY idx_ip_enrichment_status (status),
                    KEY idx_ip_enrichment_checked (last_checked)
                ) ENGINE=InnoDB
                """
            )
            # Analytics groups by VLAN, so the aggregate table must keep
            # VLAN as part of its unique key. This migration is safe for
            # existing rows: their new VLAN value defaults to zero.
            cur.execute(
                """
                SELECT COUNT(*) FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_NAME = 'traffic_stats'
                  AND COLUMN_NAME = 'vlan_id'
                """
            )
            if next(iter(cur.fetchone().values())) == 0:
                cur.execute(
                    "ALTER TABLE traffic_stats "
                    "ADD COLUMN vlan_id SMALLINT UNSIGNED NOT NULL DEFAULT 0"
                )

            cur.execute(
                """
                SELECT COUNT(*) FROM information_schema.STATISTICS
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_NAME = 'traffic_stats'
                  AND INDEX_NAME = 'PRIMARY'
                  AND COLUMN_NAME = 'vlan_id'
                """
            )
            if next(iter(cur.fetchone().values())) == 0:
                cur.execute(
                    "ALTER TABLE traffic_stats DROP PRIMARY KEY, "
                    "ADD PRIMARY KEY "
                    "(window_start, iface, proto, transport, vlan_id)"
                )
    finally:
        conn.close()


def query(sql, params=()):
    conn = db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()
    finally:
        conn.close()


def interface_snapshot():
    global _previous, _last_sample
    now = time.monotonic()
    counters = psutil.net_io_counters(pernic=True) or {}
    addresses = psutil.net_if_addrs()
    statuses = psutil.net_if_stats()
    elapsed = max(now - _last_sample, 0.001) if _last_sample is not None else 0
    result = []
    for name, counter in counters.items():
        old = _previous.get(name)
        rx = (counter.bytes_recv - old[0]) / elapsed if old and elapsed else 0
        tx = (counter.bytes_sent - old[1]) / elapsed if old and elapsed else 0
        result.append({
            "name": name,
            "download_bps": round(max(rx, 0), 1),
            "upload_bps": round(max(tx, 0), 1),
            "download_mbps": round(max(rx, 0) * 8 / 1_000_000, 3),
            "upload_mbps": round(max(tx, 0) * 8 / 1_000_000, 3),
            "bytes_recv": counter.bytes_recv,
            "bytes_sent": counter.bytes_sent,
            "packets_recv": counter.packets_recv,
            "packets_sent": counter.packets_sent,
            "is_up": bool(statuses.get(name).isup) if name in statuses else None,
            "addresses": [a.address for a in addresses.get(name, []) if a.family in (2, 10)],
        })
    _previous = {name: (c.bytes_recv, c.bytes_sent) for name, c in counters.items()}
    _last_sample = now
    return sorted(result, key=lambda item: item["name"].lower())



def get_hosts(iface):
    return query("""
        SELECT traffic.ip,
               SUM(traffic.packet_count) AS packet_count,
               SUM(traffic.bytes_total) AS bytes_total,
               MAX(traffic.last_seen) AS last_seen,
               COALESCE(dns.domain, traffic.ip) AS hostname
        FROM (
            SELECT src AS ip, COUNT(*) AS packet_count,
                   SUM(length) AS bytes_total, MAX(captured_at) AS last_seen
            FROM packets
            WHERE iface=%s
              AND src IS NOT NULL
              AND INET_ATON(src) BETWEEN INET_ATON('192.168.0.0')
                                     AND INET_ATON('192.168.255.255')
            GROUP BY src

            UNION ALL

            SELECT dst AS ip, COUNT(*) AS packet_count,
                   SUM(length) AS bytes_total, MAX(captured_at) AS last_seen
            FROM packets
            WHERE iface=%s
              AND dst IS NOT NULL
              AND INET_ATON(dst) BETWEEN INET_ATON('192.168.0.0')
                                     AND INET_ATON('192.168.255.255')
            GROUP BY dst
        ) AS traffic
        LEFT JOIN (
            SELECT ip_address,
                   SUBSTRING_INDEX(GROUP_CONCAT(domain ORDER BY last_seen DESC), ',', 1) AS domain
            FROM dns_records
            GROUP BY ip_address
        ) AS dns ON dns.ip_address = traffic.ip
        GROUP BY traffic.ip, dns.domain
        ORDER BY bytes_total DESC
        LIMIT 500
    """, (iface, iface))


def get_packets(iface, ip, params):
    sort_columns = {
        "captured_at": "p.captured_at", "dst": "p.dst", "dns_name": "dns_name",
        "length": "p.length", "proto": "p.proto", "transport": "p.transport",
        "dst_port": "p.dst_port", "src": "p.src",
    }
    sort_key = params.get("sort", ["captured_at"])[0]
    order = "ASC" if params.get("order", ["desc"])[0].lower() == "asc" else "DESC"
    sort_sql = sort_columns.get(sort_key, "p.captured_at")
    try:
        limit = min(max(int(params.get("limit", ["100"])[0]), 1), 500)
        offset = max(int(params.get("offset", ["0"])[0]), 0)
    except ValueError:
        limit, offset = 100, 0
    rows = query(f"""
        SELECT p.id, p.captured_at, p.iface, p.proto, p.transport,
               p.src, p.dst, p.src_port, p.dst_port, p.length, p.owner,
               p.vlan_id, p.payload_hex,
               CASE WHEN p.src=%s THEN p.dst ELSE p.src END AS remote_ip,
               COALESCE(dns.domain, CASE WHEN p.src=%s THEN p.dst ELSE p.src END) AS dns_name,
               enrichment.asn, enrichment.organization,
               enrichment.country_code, enrichment.country,
               enrichment.region, enrichment.city,
               enrichment.reverse_dns, enrichment.status AS enrichment_status
        FROM packets p
        LEFT JOIN (
            SELECT ip_address,
                   SUBSTRING_INDEX(GROUP_CONCAT(domain ORDER BY last_seen DESC), ',', 1) AS domain
            FROM dns_records
            GROUP BY ip_address
        ) AS dns ON dns.ip_address =
            CASE WHEN p.src=%s THEN p.dst ELSE p.src END
        LEFT JOIN ip_enrichment AS enrichment ON enrichment.ip_address =
            CASE WHEN p.src=%s THEN p.dst ELSE p.src END
        WHERE p.iface=%s AND (p.src=%s OR p.dst=%s)
        ORDER BY {sort_sql} {order}, p.id DESC
        LIMIT %s OFFSET %s
    """, (ip, ip, ip, ip, iface, ip, ip, limit, offset))
    total = query(
        "SELECT COUNT(*) AS total FROM packets WHERE iface=%s AND (src=%s OR dst=%s)",
        (iface, ip, ip),
    )[0]["total"]
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "NetworkAnalyzerDashboard/1.0"
    def end_headers(self):
        self.send_header(
            "Access-Control-Allow-Origin",
            "http://127.0.0.1:5500"
        )
        self.send_header(
            "Access-Control-Allow-Methods",
            "GET, POST, OPTIONS"
        )
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization"
        )
        super().end_headers()
    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()
    def send_json(self, data, status=200):
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        try:
            if parsed.path == "/api/interfaces":
                self.send_json({"interfaces": interface_snapshot()})

            elif parsed.path == "/api/hosts":
                iface = params.get("iface", [""])[0]
                if not iface:
                    self.send_json({"error": "iface is required"}, 400)
                else:
                    self.send_json({"hosts": get_hosts(iface)})

            elif parsed.path == "/api/packets":
                iface = params.get("iface", [""])[0]
                ip = params.get("ip", [""])[0]

                if not iface or not ip:
                    self.send_json({"error": "iface and ip are required"}, 400)
                else:
                    self.send_json(get_packets(iface, ip, params))

            elif parsed.path == "/api/health":
                self.send_json({"ok": True})

            elif parsed.path.startswith("/api/"):
                self.send_json({"error": "API endpoint not found"}, 404)

            else:
                self.serve_frontend()

        except pymysql.MySQLError as exc:
            self.send_json({
                "error": "Database query failed",
                "detail": str(exc)
            }, 500)

        except Exception as exc:
            self.send_json({
                "error": "Dashboard request failed",
                "detail": str(exc)
            }, 500)

    def serve_frontend(self):
        frontend_dir = (
            Path(__file__).resolve().parent.parent / "frontend"
        ).resolve()

        requested_path = unquote(urlsplit(self.path).path)

        if requested_path == "/":
            requested_path = "/index.html"

        file_path = (frontend_dir / requested_path.lstrip("/")).resolve()

        # Prevent access outside the frontend directory
        if not file_path.is_relative_to(frontend_dir):
            self.send_error(403)
            return

        if not file_path.is_file():
            self.send_error(404, "File not found")
            return

        content_type, _ = mimetypes.guess_type(str(file_path))

        self.send_response(200)
        self.send_header(
            "Content-Type",
            content_type or "application/octet-stream"
        )
        self.send_header("Content-Length", str(file_path.stat().st_size))
        self.end_headers()

        with file_path.open("rb") as file:
            self.wfile.write(file.read())

    def log_message(self, fmt, *args):
        print("[DASHBOARD] " + fmt % args)


def run_dashboard(stop_event=None):
    ensure_schema()
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)
    server.daemon_threads = True
    server.timeout = 0.5
    print(f"[DASHBOARD] Listening on http://{HOST}:{PORT}")

    try:
        if stop_event is None:
            server.serve_forever()
        else:
            # handle_request() respects the timeout, allowing the worker to
            # notice shutdown without calling shutdown() from its own thread.
            while not stop_event.is_set():
                server.handle_request()
    finally:
        server.server_close()
        print("[DASHBOARD] Server stopped.")

if __name__ == "__main__":
    run_dashboard()