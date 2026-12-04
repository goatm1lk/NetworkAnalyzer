"""Background enrichment for globally routable IP addresses.

Packet capture never performs DNS, ASN, or GeoIP lookups. This worker scans
persisted packets in ID order and enriches each public IP once.
"""
import ipaddress
import os
import time

import dns.exception
import dns.reversename
import dns.resolver
import pymysql
from dotenv import load_dotenv

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # GeoIP databases are optional during initial setup.
    geoip2 = None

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

BATCH_SIZE = max(100, int(os.getenv("ENRICHMENT_SCAN_BATCH", "2000")))
POLL_SECONDS = max(1, float(os.getenv("ENRICHMENT_POLL_SECONDS", "3")))
DNS_TIMEOUT = max(0.5, float(os.getenv("ENRICHMENT_DNS_TIMEOUT", "2")))
ASN_DB = os.getenv("GEOIP_ASN_DB", "/usr/share/GeoIP/GeoLite2-ASN.mmdb")
CITY_DB = os.getenv("GEOIP_CITY_DB", "/usr/share/GeoIP/GeoLite2-City.mmdb")

INSERT_SQL = """
    INSERT INTO ip_enrichment
        (ip_address, asn, organization, country_code, country, region, city,
         reverse_dns, status, error, last_checked)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, UTC_TIMESTAMP(6))
    ON DUPLICATE KEY UPDATE
        asn=VALUES(asn), organization=VALUES(organization),
        country_code=VALUES(country_code), country=VALUES(country),
        region=VALUES(region), city=VALUES(city),
        reverse_dns=VALUES(reverse_dns), status=VALUES(status),
        error=VALUES(error), last_checked=UTC_TIMESTAMP(6)
"""


def _public_ip(value):
    try:
        address = ipaddress.ip_address(value)
        return str(address) if address.is_global else None
    except (ValueError, TypeError):
        return None


def _reverse_dns(ip):
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = DNS_TIMEOUT
        answer = resolver.resolve(
            dns.reversename.from_address(ip), "PTR", lifetime=DNS_TIMEOUT
        )
        return str(answer[0]).rstrip(".").lower() if answer else None
    except (dns.exception.DNSException, OSError, ValueError):
        return None


def _lookup(ip, asn_reader, city_reader):
    asn = organization = country_code = country = region = city = None
    reverse_dns = _reverse_dns(ip)
    errors = []

    if asn_reader:
        try:
            result = asn_reader.asn(ip)
            asn = result.autonomous_system_number
            organization = result.autonomous_system_organization
        except Exception as exc:
            errors.append("ASN: " + str(exc)[:180])
    else:
        errors.append("ASN database unavailable")

    if city_reader:
        try:
            result = city_reader.city(ip)
            country_code = result.country.iso_code
            country = result.country.name
            region = result.subdivisions.most_specific.name
            city = result.city.name
        except Exception as exc:
            errors.append("GeoIP: " + str(exc)[:180])
    else:
        errors.append("City database unavailable")

    return (
        ip, asn, organization, country_code, country, region, city,
        reverse_dns, "partial" if errors else "complete",
        "; ".join(errors) or None,
    )


def run_enrichment(stop_event):
    """Backfill historical packet IPs, then follow new packets continuously."""
    print("[INIT] Public IP enrichment worker started.")
    conn = None
    asn_reader = city_reader = None
    last_packet_id = 0
    processed = set()

    try:
        if geoip2:
            if os.path.isfile(ASN_DB):
                try:
                    asn_reader = geoip2.database.Reader(ASN_DB)
                except Exception as exc:
                    print(f"[ENRICH] Could not open ASN database {ASN_DB}: {exc}")
            if os.path.isfile(CITY_DB):
                try:
                    city_reader = geoip2.database.Reader(CITY_DB)
                except Exception as exc:
                    print(f"[ENRICH] Could not open city database {CITY_DB}: {exc}")

        conn = pymysql.connect(**DB_CONFIG)
        with conn.cursor() as cur:
            cur.execute("SELECT ip_address FROM ip_enrichment WHERE status = 'complete'")
            processed.update(row[0] for row in cur.fetchall())

        while not stop_event.is_set():
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, src, dst FROM packets "
                        "WHERE id > %s ORDER BY id ASC LIMIT %s",
                        (last_packet_id, BATCH_SIZE),
                    )
                    rows = cur.fetchall()

                if not rows:
                    stop_event.wait(POLL_SECONDS)
                    continue

                for packet_id, src, dst in rows:
                    if stop_event.is_set():
                        break

                    for candidate in (src, dst):
                        ip = _public_ip(candidate)
                        if not ip or ip in processed:
                            continue

                        values = _lookup(ip, asn_reader, city_reader)
                        with conn.cursor() as cur:
                            cur.execute(INSERT_SQL, values)
                        conn.commit()
                        processed.add(ip)
                        print(f"[ENRICH] {ip}: {values[8]}")

                    # Advance only after both endpoints have been handled. If
                    # the database fails mid-row, reconnect and retry this row.
                    last_packet_id = packet_id

            except pymysql.MySQLError as exc:
                print(f"[ENRICH] Database error; reconnecting: {exc}")
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
                if stop_event.wait(3):
                    break
                conn = pymysql.connect(**DB_CONFIG)
                with conn.cursor() as cur:
                    cur.execute("SELECT ip_address FROM ip_enrichment")
                    processed.update(row[0] for row in cur.fetchall())

            except Exception as exc:
                print(f"[ENRICH] Worker error: {exc}")
                if stop_event.wait(3):
                    break

    finally:
        if conn:
            conn.close()
        for reader in (asn_reader, city_reader):
            if reader:
                reader.close()
        print("[STOP] Public IP enrichment worker stopped.")
