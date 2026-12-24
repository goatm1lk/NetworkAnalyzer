"""Read-only HTTP dashboard for NetworkAnalyzer."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import psutil
import pymysql
from runtime_metrics import get_api_metrics, get_capture_metrics, record_api_request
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
MONITOR_INTERFACE = (os.getenv("MONITOR_INTERFACE") or os.getenv("CAPTURE_INTERFACES", "").split(",")[0].strip() or "ens19")
INDEX_FILE = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
_previous = {}
_last_sample = None

# Per-interface host response cache, process-local and short-lived.
HOST_CACHE_TTL_SECONDS = max(1, int(os.getenv("HOST_CACHE_TTL_SECONDS", "30")))
_host_cache = {}
_destination_cache = {}
_host_cache_lock = __import__("threading").Lock()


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
                ("ALTER TABLE dns_records ADD INDEX idx_dns_ip_last_seen (ip_address, last_seen)", 1061),
            ):
                try:
                    cur.execute(statement)
                except pymysql.err.OperationalError as exc:
                    if exc.args[0] != duplicate_code:
                        raise
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS host_traffic_stats (
                    window_start DATETIME NOT NULL,
                    iface VARCHAR(64) NOT NULL,
                    ip_address VARCHAR(45) NOT NULL,
                    packet_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    bytes_total BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    last_seen DATETIME(6) NOT NULL,
                    PRIMARY KEY (window_start, iface, ip_address),
                    KEY idx_host_traffic_iface_ip_time (iface, ip_address, window_start),
                    KEY idx_host_traffic_window (window_start)
                ) ENGINE=InnoDB
                """
            )

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS host_destination_stats (
                    window_start DATETIME NOT NULL,
                    iface VARCHAR(64) NOT NULL,
                    host_ip VARCHAR(45) NOT NULL,
                    remote_ip VARCHAR(45) NOT NULL,
                    packet_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    last_seen DATETIME(6) NOT NULL,
                    PRIMARY KEY (window_start, iface, host_ip, remote_ip),
                    KEY idx_hdst_iface_host_time (iface, host_ip, window_start),
                    KEY idx_hdst_window (window_start)
                ) ENGINE=InnoDB
                """
            )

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




def get_bandwidth(iface):
    """Return captured traffic history and rolling per-host rates."""
    timeline = query("""
        SELECT FROM_UNIXTIME(minute_bucket * 60) AS bucket,
               bytes_total,
               packet_count
        FROM (
            SELECT FLOOR(UNIX_TIMESTAMP(window_start) / 60) AS minute_bucket,
                   SUM(bytes) AS bytes_total,
                   SUM(packets) AS packet_count
            FROM traffic_stats
            WHERE iface = %s
              AND window_start >= UTC_TIMESTAMP() - INTERVAL 60 MINUTE
            GROUP BY minute_bucket
        ) AS minute_stats
        ORDER BY minute_bucket ASC
    """, (iface,))
    for row in timeline:
        row["mbps"] = round((int(row["bytes_total"]) * 8) / 60 / 1_000_000, 4)

    summary = query("""
        SELECT COALESCE(SUM(bytes), 0) AS bytes_total,
               COALESCE(SUM(packets), 0) AS packet_count
        FROM traffic_stats
        WHERE iface = %s
          AND window_start >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
    """, (iface,))[0]

    current = query("""
        SELECT COALESCE(SUM(length), 0) AS bytes_total,
               COUNT(*) AS packet_count
        FROM packets
        WHERE iface = %s
          AND captured_at >= UTC_TIMESTAMP() - INTERVAL 60 SECOND
    """, (iface,))[0]
    current_mbps = round((int(current["bytes_total"]) * 8) / 60 / 1_000_000, 4)

    hosts = query("""
        SELECT traffic.ip,
               COALESCE(dns.domain, traffic.ip) AS hostname,
               SUM(traffic.upload_bytes) AS upload_bytes,
               SUM(traffic.download_bytes) AS download_bytes
        FROM (
            SELECT src AS ip, SUM(length) AS upload_bytes, 0 AS download_bytes
            FROM packets
            WHERE iface = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 60 SECOND
              AND src IS NOT NULL
              AND INET_ATON(src) BETWEEN INET_ATON('192.168.0.0')
                                     AND INET_ATON('192.168.255.255')
            GROUP BY src
            UNION ALL
            SELECT dst AS ip, 0 AS upload_bytes, SUM(length) AS download_bytes
            FROM packets
            WHERE iface = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 60 SECOND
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
        ORDER BY (SUM(traffic.upload_bytes) + SUM(traffic.download_bytes)) DESC
        LIMIT 10
    """, (iface, iface))
    for host in hosts:
        host["upload_bytes"] = int(host["upload_bytes"] or 0)
        host["download_bytes"] = int(host["download_bytes"] or 0)
        host["upload_mbps"] = round(host["upload_bytes"] * 8 / 60 / 1_000_000, 4)
        host["download_mbps"] = round(host["download_bytes"] * 8 / 60 / 1_000_000, 4)
        host["total_bytes"] = host["upload_bytes"] + host["download_bytes"]

    return {
        "iface": iface,
        "timeline": timeline,
        "top_hosts": hosts,
        "total_bytes_24h": int(summary["bytes_total"] or 0),
        "total_packets_24h": int(summary["packet_count"] or 0),
        "current_mbps": current_mbps,
        "current_bytes_60s": int(current["bytes_total"] or 0),
    }



def get_hosts(iface):
    """Return 24-hour host totals from minute rollups, with a short cache."""
    now = time.monotonic()
    with _host_cache_lock:
        cached = _host_cache.get(iface)
        if cached and now - cached["created_at"] < HOST_CACHE_TTL_SECONDS:
            return cached["hosts"]

    sql = """
        SELECT
            traffic.ip_address AS ip,
            SUM(traffic.packet_count) AS packet_count,
            SUM(traffic.bytes_total) AS bytes_total,
            MAX(traffic.last_seen) AS last_seen,
            COALESCE(
                (
                    SELECT dns.domain
                    FROM dns_records AS dns
                    WHERE dns.ip_address = traffic.ip_address
                    ORDER BY dns.last_seen DESC
                    LIMIT 1
                ),
                traffic.ip_address
            ) AS hostname
        FROM host_traffic_stats AS traffic
        WHERE traffic.iface = %s
          AND traffic.window_start >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
        GROUP BY traffic.ip_address
        ORDER BY SUM(traffic.bytes_total) DESC
        LIMIT 500
    """
    hosts = query(sql, (iface,))

    # Successful results only; failures are not cached.
    with _host_cache_lock:
        _host_cache[iface] = {"created_at": time.monotonic(), "hosts": hosts}
    return hosts


def get_packets(iface, ip, params):
    """Return a bounded packet page using indexed keyset seeks by default."""
    sort_columns = {
        "captured_at": "p.captured_at",
        "dst": "p.dst",
        "dns_name": "dns_name",
        "length": "p.length",
        "proto": "p.proto",
        "transport": "p.transport",
        "dst_port": "p.dst_port",
        "src": "p.src",
    }
    sort_key = params.get("sort", ["captured_at"])[0]
    order = "ASC" if params.get("order", ["desc"])[0].lower() == "asc" else "DESC"
    sort_sql = sort_columns.get(sort_key, "p.captured_at")

    try:
        limit = min(max(int(params.get("limit", ["100"])[0]), 1), 500)
        offset = max(int(params.get("offset", ["0"])[0]), 0)
        cursor_id = int(params.get("cursor_id", ["0"])[0])
        cursor_time = params.get("cursor_time", [""])[0]
    except (ValueError, TypeError):
        limit, offset, cursor_id, cursor_time = 100, 0, 0, ""

    direction = params.get("direction", ["next"])[0].lower()
    if direction not in ("next", "prev"):
        direction = "next"
    cursor_mode = sort_key == "captured_at"
    query_order = order
    if cursor_mode and direction == "prev":
        query_order = "ASC" if order == "DESC" else "DESC"

    # Put cursor boundaries into each indexed UNION branch. Applying them only
    # outside a UNION-derived table can force MySQL to materialize many rows.
    cursor_filter = ""
    cursor_values = []
    if cursor_mode and cursor_time and cursor_id > 0:
        comparator = "<" if query_order == "DESC" else ">"
        cursor_filter = (
            f" AND (captured_at {comparator} %s"
            f" OR (captured_at = %s AND id {comparator} %s))"
        )
        cursor_values = [cursor_time, cursor_time, cursor_id]

    select_sql = """
        SELECT
            p.id, p.captured_at, p.iface, p.proto, p.transport,
            p.src, p.dst, p.src_port, p.dst_port, p.length,
            p.owner, p.vlan_id, p.payload_hex,
            CASE WHEN p.src = %s THEN p.dst ELSE p.src END AS remote_ip,
            COALESCE(
                (SELECT dns.domain FROM dns_records AS dns
                 WHERE dns.ip_address = CASE WHEN p.src = %s THEN p.dst ELSE p.src END
                 ORDER BY dns.last_seen DESC LIMIT 1),
                CASE WHEN p.src = %s THEN p.dst ELSE p.src END
            ) AS dns_name,
            enrichment.asn, enrichment.organization, enrichment.country_code,
            enrichment.country, enrichment.region, enrichment.city,
            enrichment.reverse_dns, enrichment.status AS enrichment_status
        FROM (
            SELECT id, captured_at, iface, proto, transport, src, dst,
                   src_port, dst_port, length, owner, vlan_id, payload_hex
            FROM packets
            WHERE iface = %s AND src = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
    """ + cursor_filter + """
            UNION
            SELECT id, captured_at, iface, proto, transport, src, dst,
                   src_port, dst_port, length, owner, vlan_id, payload_hex
            FROM packets
            WHERE iface = %s AND dst = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
    """ + cursor_filter + """
        ) AS p
        LEFT JOIN ip_enrichment AS enrichment
          ON enrichment.ip_address = CASE WHEN p.src = %s THEN p.dst ELSE p.src END
    """
    sql_params = [ip, ip, ip, iface, ip] + cursor_values + [iface, ip] + cursor_values + [ip]

    if cursor_mode:
        # Bounded top-K from each indexed branch; UNION ALL is safe after
        # excluding packets where src and dst are both the selected host.
        # Enrichment/DNS is applied only to the merged page-sized candidate set.
        candidate_limit = limit + 1
        candidate_sql = """
            SELECT id, captured_at
            FROM (
                (SELECT id, captured_at
                 FROM packets
                 WHERE iface = %s AND src = %s
                   AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
        """ + cursor_filter + """
                 ORDER BY captured_at """ + query_order + """, id """ + query_order + """
                 LIMIT %s)
                UNION ALL
                (SELECT id, captured_at
                 FROM packets
                 WHERE iface = %s AND dst = %s
                   AND (src IS NULL OR src <> %s)
                   AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
        """ + cursor_filter + """
                 ORDER BY captured_at """ + query_order + """, id """ + query_order + """
                 LIMIT %s)
            ) AS branch_candidates
            ORDER BY captured_at """ + query_order + """, id """ + query_order + """
            LIMIT %s
        """
        bounded_params = (
            [iface, ip] + cursor_values + [candidate_limit]
            + [iface, ip, ip] + cursor_values + [candidate_limit, candidate_limit]
        )
        page_sql = """
            SELECT
                p.id, p.captured_at, p.iface, p.proto, p.transport,
                p.src, p.dst, p.src_port, p.dst_port, p.length,
                p.owner, p.vlan_id, p.payload_hex,
                CASE WHEN p.src = %s THEN p.dst ELSE p.src END AS remote_ip,
                COALESCE(
                    (SELECT dns.domain FROM dns_records AS dns
                     WHERE dns.ip_address = CASE WHEN p.src = %s THEN p.dst ELSE p.src END
                     ORDER BY dns.last_seen DESC LIMIT 1),
                    CASE WHEN p.src = %s THEN p.dst ELSE p.src END
                ) AS dns_name,
                enrichment.asn, enrichment.organization, enrichment.country_code,
                enrichment.country, enrichment.region, enrichment.city,
                enrichment.reverse_dns, enrichment.status AS enrichment_status
            FROM packets AS p
            JOIN (
        """ + candidate_sql + """
            ) AS candidates ON candidates.id = p.id
            LEFT JOIN ip_enrichment AS enrichment
              ON enrichment.ip_address = CASE WHEN p.src = %s THEN p.dst ELSE p.src END
            ORDER BY candidates.captured_at """ + query_order + """, candidates.id """ + query_order
        rows = query(page_sql, [ip, ip, ip] + bounded_params + [ip])
        has_more = len(rows) > limit
        rows = rows[:limit]
        if direction == "prev":
            rows.reverse()
        return {
            "items": rows,
            "limit": limit,
            "has_more": has_more,
            "cursor_mode": True,
            "direction": direction,
        }

    rows = query(
        f"{select_sql} ORDER BY {sort_sql} {order}, p.id DESC LIMIT %s OFFSET %s",
        sql_params + [limit, offset],
    )
    total = query("""
        SELECT COUNT(*) AS total
        FROM (
            SELECT id FROM packets
            WHERE iface = %s AND src = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
            UNION
            SELECT id FROM packets
            WHERE iface = %s AND dst = %s
              AND captured_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
        ) AS matching_packets
    """, (iface, ip, iface, ip))[0]["total"]
    return {
        "items": rows, "total": total, "limit": limit, "offset": offset,
        "has_more": offset + len(rows) < total, "cursor_mode": False,
    }



def get_host_destinations(iface, ip, page=1):
    """Aggregate destination counts once, resolve DNS in batches, and return a 10-row page."""
    page_size = 10
    try:
        page = min(max(int(page), 1), 1000000)
    except (ValueError, TypeError):
        page = 1

    cache_key = (iface, ip)
    now = time.monotonic()
    with _host_cache_lock:
        cached = _destination_cache.get(cache_key)
        if cached and now - cached["created_at"] < HOST_CACHE_TTL_SECONDS:
            aggregate = cached["aggregate"]
        else:
            aggregate = None

    if aggregate is None:
        # Read pre-aggregated minute buckets instead of rescanning raw packets.
        # The analytics worker maintains this rollup transactionally with its cursor.
        remote_rows = query("""
            SELECT remote_ip,
                   SUM(packet_count) AS packet_count,
                   MAX(last_seen) AS last_seen
            FROM host_destination_stats
            WHERE iface = %s
              AND host_ip = %s
              AND window_start >= UTC_TIMESTAMP() - INTERVAL 24 HOUR
            GROUP BY remote_ip
        """, (iface, ip))

        # Resolve names in batches, avoiding one DNS query per remote IP.
        dns_by_ip = {}
        remote_ips = [row["remote_ip"] for row in remote_rows if row.get("remote_ip")]
        for offset in range(0, len(remote_ips), 500):
            batch = remote_ips[offset:offset + 500]
            placeholders = ",".join(["%s"] * len(batch))
            dns_rows = query(
                "SELECT ip_address, domain FROM dns_records "
                "WHERE ip_address IN (" + placeholders + ") "
                "ORDER BY ip_address, last_seen DESC",
                tuple(batch),
            )
            for dns_row in dns_rows:
                dns_by_ip.setdefault(dns_row["ip_address"], dns_row["domain"])

        grouped = {}
        total_packets = 0
        for row in remote_rows:
            remote_ip = row["remote_ip"]
            destination = dns_by_ip.get(remote_ip) or remote_ip
            packet_count = int(row["packet_count"] or 0)
            total_packets += packet_count
            group = grouped.setdefault(destination, {
                "destination": destination,
                "packet_count": 0,
                "last_seen": row["last_seen"],
                "ip_count": 0,
            })
            group["packet_count"] += packet_count
            group["ip_count"] += 1
            if row["last_seen"] and (
                not group["last_seen"] or row["last_seen"] > group["last_seen"]
            ):
                group["last_seen"] = row["last_seen"]

        all_items = sorted(
            grouped.values(),
            key=lambda item: (-item["packet_count"], item["destination"]),
        )
        aggregate = {
            "items": all_items,
            "total_packets": total_packets,
            "unique_destinations": len(all_items),
        }
        with _host_cache_lock:
            _destination_cache[cache_key] = {
                "created_at": time.monotonic(),
                "aggregate": aggregate,
            }

    total_items = aggregate["unique_destinations"]
    total_pages = (total_items + page_size - 1) // page_size
    start_index = (page - 1) * page_size
    return {
        "items": aggregate["items"][start_index:start_index + page_size],
        "total_packets": aggregate["total_packets"],
        "unique_destinations": total_items,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "has_more": page < total_pages,
        "window": "24h",
    }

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
        self._response_status = status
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
        request_started = time.perf_counter()
        self._response_status = 200

        try:
            if parsed.path == "/api/bandwidth":
                iface = params.get("iface", [MONITOR_INTERFACE])[0] or MONITOR_INTERFACE
                self.send_json(get_bandwidth(iface))

            elif parsed.path == "/api/interfaces":
                self.send_json({"interfaces": interface_snapshot()})

            elif parsed.path == "/api/hosts":
                iface = params.get("iface", [""])[0]
                if not iface:
                    self.send_json({"error": "iface is required"}, 400)
                else:
                    self.send_json({"hosts": get_hosts(iface)})

            elif parsed.path == "/api/host-destinations":
                iface = params.get("iface", [""])[0]
                ip = params.get("ip", [""])[0]
                if not iface or not ip:
                    self.send_json({"error": "iface and ip are required"}, 400)
                else:
                    page = params.get("page", ["1"])[0]
                    self.send_json(get_host_destinations(iface, ip, page))

            elif parsed.path == "/api/packets":
                iface = params.get("iface", [""])[0]
                ip = params.get("ip", [""])[0]

                if not iface or not ip:
                    self.send_json({"error": "iface and ip are required"}, 400)
                else:
                    self.send_json(get_packets(iface, ip, params))

            elif parsed.path == "/api/health":
                self.send_json({"ok": True})

            elif parsed.path == "/api/metrics":
                self.send_json({
                    "capture": get_capture_metrics(),
                    "api": get_api_metrics(),
                })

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

        finally:
            # Do not include /api/metrics in its own measurements.
            if parsed.path.startswith("/api/") and parsed.path != "/api/metrics":
                duration_ms = (time.perf_counter() - request_started) * 1000
                record_api_request(
                    parsed.path,
                    duration_ms,
                    getattr(self, "_response_status", 500),
                )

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