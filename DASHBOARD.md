# NetworkAnalyzer dashboard

The dashboard is started automatically by `backend/main.py`.

## Configuration

Add these optional settings to your existing environment file:

```env
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8080
```

The default binds only to loopback. For remote browser access, keep that binding and publish it through your existing reverse proxy with HTTPS and authentication. Do not expose the unauthenticated dashboard port directly to the public internet.

## Features

- Live upload/download rates for each OS network interface (sampled from psutil counters).
- Interface drill-down to observed source and destination IPs, traffic totals, last-seen time, and the best available DNS hostname.
- Per-host packet history with sortable capture time, destination IP, DNS name, public-IP ASN/organization, approximate GeoIP location, reverse DNS, and packet size; includes protocol and ports.
- Bounded 256-byte TCP/UDP payload previews stored as hex. HTTPS/TLS and other encrypted payloads remain encrypted; packets without transport payload show no preview.

## Existing database migration

On startup, the dashboard checks for and adds the nullable `packets.payload_hex` column if it is missing. Existing packet rows are preserved. Fresh installs also get the column from `mysql/CREATE.sql`.

## Install/update

Install the updated Python requirements in the same virtual environment used by NetworkAnalyzer, then restart the existing NetworkAnalyzer service/process. No separate dashboard process is required. The default URL on the Ubuntu host is `http://127.0.0.1:8080/`.

## Public IP enrichment

Public IP enrichment runs in a separate background worker. Packet capture only parses and queues packet data; it does not perform DNS, ASN, or GeoIP network lookups. The worker scans existing packet history and newly captured packets, then caches results in the `ip_enrichment` table.

The worker uses local MaxMind GeoLite2 databases when present:

- `GeoLite2-ASN.mmdb` for ASN and network organization.
- `GeoLite2-City.mmdb` for approximate country, region, and city.
- DNS PTR lookups for reverse DNS names.

Install the Python requirements in the project virtual environment. Obtain a free GeoLite2 account and create a license key at MaxMind. Install MaxMind's `geoipupdate` utility, then create `/etc/GeoIP.conf` with your account ID, license key, database directory, and edition IDs. For example (replace the credential placeholders locally; never commit this file):

```ini
AccountID YOUR_ACCOUNT_ID
LicenseKey YOUR_LICENSE_KEY
EditionIDs GeoLite2-ASN GeoLite2-City
DatabaseDirectory /usr/share/GeoIP
```

Then run `sudo geoipupdate` to download the databases. Keep the key in the server's protected MaxMind configuration, not in Git or the project `.env`. Set the database paths if your installation stores the MMDB files elsewhere:

```env
GEOIP_ASN_DB=/usr/share/GeoIP/GeoLite2-ASN.mmdb
GEOIP_CITY_DB=/usr/share/GeoIP/GeoLite2-City.mmdb
ENRICHMENT_DNS_TIMEOUT=2
ENRICHMENT_POLL_SECONDS=3
ENRICHMENT_SCAN_BATCH=2000
```

If either database is missing, the worker still attempts reverse DNS and records that GeoIP data is unavailable. Locations are approximate and should not be interpreted as a street address or precise device location. The worker stores enrichment in MySQL so existing results are reused after restarts.

The dashboard now defaults to `127.0.0.1`. For remote access, use a reverse proxy with HTTPS and authentication; do not expose port 8080 directly.
