# NetworkAnalyzer

NetworkAnalyzer is a self-hosted network traffic monitoring and analysis application. It captures packets from selected network interfaces, stores packet and DNS observations in MySQL, and provides a browser-based dashboard for reviewing interface activity, hosts, packet history, and bandwidth trends.

The application is designed to run on a Linux server with access to the network interfaces being monitored. It can be used in a lab environment with a managed switch configured for port mirroring.

## Features

- **Live packet capture:** Capture traffic from one or more configured interfaces using Scapy.
- **Packet and protocol details:** Record capture time, interface, source and destination IP addresses, IP protocol, transport protocol, ports, packet length, and VLAN ID when present.
- **DNS observations:** Extract DNS A and AAAA address records from observed DNS responses and retain DNS mapping history.
- **Dashboard:** Serve the web interface and JSON API from the Python backend.
- **Interface overview:** View upload and download rates for operating-system network interfaces.
- **Traffic bandwidth analytics:** View throughput history, captured traffic totals, and top observed hosts for the configured monitoring interface.
- **Host drill-down:** Review observed IP addresses, traffic totals, last-seen time, and available DNS hostnames.
- **Packet history:** Inspect per-host packet activity, including protocol, ports, packet size, DNS name, and available public-IP enrichment.
- **Public IP enrichment:** Optionally look up ASN/organization, approximate GeoIP location, and reverse DNS for globally routable IP addresses.
- **Background workers:** Run packet capture, traffic aggregation, IP enrichment, and database retention under one application entry point.
- **Runtime observability:** Inspect capture PPS, MySQL-committed packet rates, application queue drops, and dashboard API latency (average, p50, p95, and maximum).
- **Configurable retention:** By default, packet and DNS history is retained for 14 days and traffic aggregates for 30 days.

## Technology stack

| Component | Technology |
| --- | --- |
| Packet capture and parsing | Python, Scapy |
| Backend and dashboard API | Python standard-library HTTP server |
| Frontend | HTML, CSS, JavaScript |
| Database | MySQL, PyMySQL |
| Interface statistics | psutil |
| DNS lookups | dnspython |
| Public IP enrichment | GeoIP2 / MaxMind GeoLite2 (optional) |
| Deployment environment | Linux / Ubuntu |

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the infrastructure diagram and component responsibilities.

1. The capture worker listens on each configured network interface.
2. Scapy parses packets and places packet and DNS data into bounded queues.
3. Database workers batch and write observations to MySQL.
4. The traffic analytics worker aggregates packet counts and bytes into the traffic_stats table.
5. The enrichment worker processes globally routable IP addresses separately from packet capture and caches results in ip_enrichment.
6. The retention worker periodically removes expired packet, DNS, and aggregate records.
7. The dashboard serves the frontend and API endpoints from the same Python process.

Keeping DNS and GeoIP lookups out of the packet-capture callback helps prevent lookup latency from interrupting packet processing.

## Requirements

- Linux server (Ubuntu is the primary deployment environment)
- Python 3.10 or newer
- MySQL server
- Git
- Network access to the interfaces you intend to monitor
- Sufficient privileges to capture packets on those interfaces

For switch-based monitoring, configure port mirroring/SPAN on the managed switch and connect the mirror destination to a network interface on the NetworkAnalyzer host. The mirrored interface should receive the traffic you intend to inspect. NetworkAnalyzer does not configure switch mirroring or pfSense rules for you.

## Installation

### 1. Clone the repository

~~~bash
git clone https://github.com/goatm1lk/NetworkAnalyzer.git
cd NetworkAnalyzer
~~~

### 2. Create a virtual environment

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
~~~

### 3. Create the MySQL database and tables

Run the schema script:

~~~bash
mysql -u root -p < mysql/CREATE.sql
~~~

Create a dedicated database user rather than using the MySQL root account. For example, connect to MySQL as an administrator and run the following statements after replacing the password with a strong local secret:

~~~sql
CREATE USER 'networkanalyzer'@'localhost' IDENTIFIED BY 'REPLACE_WITH_A_STRONG_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
ON network_capture.* TO 'networkanalyzer'@'localhost';
FLUSH PRIVILEGES;
~~~

If MySQL is hosted on another machine, adjust the MySQL account host and the application database connection settings accordingly. Restrict database network access to the application host.

### 4. Configure environment variables

Copy the example configuration:

~~~bash
cp exampleenv .env
~~~

Edit .env and provide the database credentials and capture interface names:

~~~env
# MySQL
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=networkanalyzer
DB_PASSWORD=REPLACE_WITH_A_STRONG_PASSWORD
DB_NAME=network_capture

# Comma-separated list of interfaces to capture
CAPTURE_INTERFACES=ens19

# Optional public IP enrichment databases
GEOIP_ASN_DB=/usr/share/GeoIP/GeoLite2-ASN.mmdb
GEOIP_CITY_DB=/usr/share/GeoIP/GeoLite2-City.mmdb
ENRICHMENT_DNS_TIMEOUT=2
ENRICHMENT_POLL_SECONDS=3
ENRICHMENT_SCAN_BATCH=2000

# Dashboard
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8080
MONITOR_INTERFACE=ens19
~~~

Set CAPTURE_INTERFACES to the actual interface name(s) on your server. Multiple interfaces can be separated by commas, for example:

~~~env
CAPTURE_INTERFACES=ens19,ens20
~~~

If CAPTURE_INTERFACES is empty, the application attempts to discover available non-loopback interfaces. Explicit configuration is recommended for predictable monitoring.

MONITOR_INTERFACE selects the interface used for the dashboard's captured-traffic bandwidth view. If it is omitted, the application uses the first configured capture interface, falling back to ens19.

Keep .env private. Do not commit database passwords, MaxMind credentials, or other secrets to the repository.

### 5. Start NetworkAnalyzer

From the repository root, start the application with the privileges required for packet capture:

~~~bash
sudo .venv/bin/python backend/main.py
~~~

The main entry point starts the dashboard, traffic analytics, retention, and IP enrichment workers, then starts packet capture on the configured interfaces. Stop the application with Ctrl+C or a SIGTERM signal so the workers can shut down cleanly.

The dashboard is available locally at:

~~~text
http://127.0.0.1:8080/
~~~

Health endpoint:

~~~text
http://127.0.0.1:8080/api/health
~~~

## Dashboard API

The dashboard exposes the following read-only GET endpoints:

The `/api/metrics` endpoint is intended for runtime diagnostics. Its counters reset when the process restarts; it does not replace historical packet records in MySQL. API latency samples are held in memory (up to 1,000 recent requests per route), and the metrics endpoint excludes its own requests.


| Endpoint | Description |
| --- | --- |
| /api/health | Returns a basic dashboard health response. |
| /api/metrics | Returns process-local packet capture throughput, application queue-drop counters, MySQL commit rates, and recent API latency statistics. |
| /api/interfaces | Returns operating-system interface traffic counters and rates. |
| /api/bandwidth?iface=ens19 | Returns bandwidth and captured-traffic statistics for an interface. |
| /api/hosts?iface=ens19 | Returns hosts observed on the specified interface. |
| /api/packets?iface=ens19&ip=192.168.1.10 | Returns packet history for the specified interface and IP. |

The packet-history endpoint supports query parameters used by the dashboard for sorting and pagination. See frontend/index.js and backend/dashboard.py for the current request parameters and response structure.

## Public IP enrichment (optional)

The enrichment worker can add information for globally routable IP addresses, including:

- Autonomous System Number (ASN)
- Network organization
- Approximate country, region, and city
- Reverse DNS (PTR) hostname

GeoIP enrichment requires the MaxMind GeoLite2 databases. Create a free MaxMind account, obtain a license key, and install the MaxMind geoipupdate utility on the server. Configure /etc/GeoIP.conf with your account ID, license key, database directory, and edition IDs:

~~~ini
AccountID YOUR_ACCOUNT_ID
LicenseKey YOUR_LICENSE_KEY
EditionIDs GeoLite2-ASN GeoLite2-City
DatabaseDirectory /usr/share/GeoIP
~~~

Then download the databases:

~~~bash
sudo geoipupdate
~~~

The expected database files are:

- /usr/share/GeoIP/GeoLite2-ASN.mmdb
- /usr/share/GeoIP/GeoLite2-City.mmdb

Set GEOIP_ASN_DB and GEOIP_CITY_DB in .env if the files are stored elsewhere. The worker can still perform reverse DNS lookups if the GeoIP databases are unavailable. Enrichment is cached in MySQL so completed lookups can be reused.

GeoIP results are approximate network-location information. They do not identify a device's precise physical location.

## Data retention

The retention worker runs automatically when starting backend/main.py.

| Data | Default retention | Environment variable |
| --- | ---: | --- |
| Packet records | 14 days | PACKET_RETENTION_DAYS |
| DNS mappings and observations | 14 days | DNS_RETENTION_DAYS |
| Traffic aggregates | 30 days | STATS_RETENTION_DAYS |

Additional controls:

- RETENTION_INTERVAL_SECONDS — cleanup interval (default: 86400 seconds / 24 hours).
- RETENTION_BATCH_SIZE — maximum rows removed per batch (default: 50000).

Retention deletes records in batches to reduce the impact of cleanup on packet inserts and dashboard queries.

## Database schema

The schema is defined in mysql/CREATE.sql. The main tables are:

| Table | Purpose |
| --- | --- |
| packets | Captured packet metadata and bounded payload previews. |
| dns_records | Latest observed DNS address mappings. |
| dns_observations | Individual DNS mapping observations over time. |
| traffic_stats | Aggregated packet and byte counts by time window, interface, protocol, transport, and VLAN. |
| analytics_state | Tracks the packet ID processed by the analytics worker. |
| ip_enrichment | Cached public-IP ASN, GeoIP, and reverse-DNS results. |

On startup, the dashboard checks for a compatible schema addition to the packet table. Existing packet rows are preserved.

## Security and privacy notes

- The dashboard does not provide built-in authentication. Keep it bound to 127.0.0.1 and use a reverse proxy that provides HTTPS and authentication for remote access.
- Do not expose the unauthenticated dashboard port directly to the public internet.
- Restrict access to MySQL and use a dedicated database account with only the permissions needed by the application.
- Keep .env, MaxMind credentials, and database backups out of version control.
- Packet capture can collect sensitive network metadata. Only monitor networks and devices you own or are authorized to administer.
- Payload previews are limited to the first 256 bytes of TCP/UDP payload and stored as hexadecimal. Encrypted application traffic such as HTTPS/TLS remains encrypted; the preview is not a decryption feature.

## Repository layout

~~~text
NetworkAnalyzer/
├── backend/
│   ├── main.py                 # Application entry point and worker lifecycle
│   ├── sniffer.py              # Packet capture, parsing, and database queues
│   ├── dashboard.py            # HTTP dashboard and JSON API
│   ├── trafficAnalytics.py     # Packet/byte aggregation worker
│   ├── ip_enrichment.py        # Public IP enrichment worker
│   ├── retention.py            # Database retention worker
│   ├── trackBandwidth.py       # Interface bandwidth sampling utility
│   ├── capturePacket.py        # Standalone packet capture utility
│   └── is_local_ip.py          # Local IP helper
├── frontend/
│   ├── index.html
│   ├── index.css
│   └── index.js
├── mysql/
│   └── CREATE.sql              # Database and table definitions
├── captures/                   # Capture output directory
├── DASHBOARD.md                # Dashboard-specific documentation
├── exampleenv                  # Example environment configuration
└── requirements.txt
~~~

## Tests

Run the lightweight runtime-metrics unit tests from the repository root:

~~~bash
python -m unittest discover -s tests -v
~~~

## Troubleshooting

**No capture interfaces are available**

- Run ip link to confirm the interface name.
- Confirm that the interface is up.
- Check that CAPTURE_INTERFACES contains the exact interface name.
- Confirm the process has the privileges required for packet capture.

**No packets appear in the dashboard**

- Verify that the selected interface is receiving traffic.
- If using a managed switch, verify the source and destination ports in the port-mirroring configuration.
- Check the application output for capture, queue, or database errors.
- Confirm that the database connection settings in .env are correct.

**The dashboard cannot connect to MySQL**

- Verify that MySQL is running and reachable from the NetworkAnalyzer host.
- Check DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, and DB_NAME.
- Confirm that the database user has permissions on network_capture.

**The dashboard is not reachable from another computer**

- The default DASHBOARD_HOST=127.0.0.1 listens only on the server itself.
- For remote access, configure a reverse proxy with HTTPS and authentication. Do not expose the dashboard directly without access controls.

## Current limitations

- The dashboard is intended for trusted, self-hosted environments and has no built-in user authentication.
- GeoIP location is approximate and depends on locally installed MaxMind databases.
- HTTPS/TLS payloads are not decrypted.
- Packet capture visibility depends on the network topology and switch/router mirroring configuration.

## License

No license file is currently included in this repository. Unless a license is added, all rights remain with the copyright holder and reuse is not automatically granted.
