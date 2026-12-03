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
- Per-host packet history with sortable capture time, destination IP, DNS name, and packet size; includes protocol and ports.
- Bounded 256-byte TCP/UDP payload previews stored as hex. HTTPS/TLS and other encrypted payloads remain encrypted; packets without transport payload show no preview.

## Existing database migration

On startup, the dashboard checks for and adds the nullable `packets.payload_hex` column if it is missing. Existing packet rows are preserved. Fresh installs also get the column from `mysql/CREATE.sql`.

## Install/update

Install the updated Python requirements in the same virtual environment used by NetworkAnalyzer, then restart the existing NetworkAnalyzer service/process. No separate dashboard process is required. The default URL on the Ubuntu host is `http://127.0.0.1:8080/`.
