# NetworkAnalyzer Architecture

This document describes the lab deployment at a logical level. Physical port numbers
and the exact attachment method of the capture NIC are intentionally omitted because
they can change with switch and host configuration.

## High-level data flow

```mermaid
flowchart LR
    WAN((Internet / WAN)) --> PVE["Proxmox host"]
    PVE --> PFS["pfSense VM<br/>Routing, firewall, VLAN gateways"]
    PFS <--> SW["Managed Ethernet switch<br/>LAN / VLAN connectivity"]

    SW --> LAN["Internal clients and servers"]
    SW -. "SPAN / port-mirror copy" .-> NIC["Ubuntu NetworkAnalyzer host<br/>5 configured capture interfaces"]

    subgraph NA["NetworkAnalyzer application"]
      NIC --> SCAPY["Scapy capture workers"]
      SCAPY --> PARSE["Packet parsing<br/>DNS extraction"]
      PARSE --> Q["Bounded packet / DNS queues"]
      Q --> DBW["Batch database workers"]
      DBW --> MYSQL[("MySQL<br/>packets, DNS, traffic_stats,<br/>IP enrichment")]
      MYSQL --> API["Python dashboard + REST API"]
      API --> WEB["Browser dashboard"]
      MYSQL --> ANALYTICS["Traffic analytics worker"]
      ANALYTICS --> MYSQL
    end
```

## Component responsibilities

| Component | Responsibility |
| --- | --- |
| Proxmox | Virtualization platform hosting the pfSense virtual machine. |
| pfSense | Routing, firewall policy, and VLAN gateway services. |
| Managed switch | Connects LAN devices and sends selected traffic to a mirror destination. |
| Ubuntu NetworkAnalyzer host | Runs packet capture, database workers, analytics, and dashboard services. |
| Scapy | Captures and parses packets received on configured interfaces. |
| Bounded queues | Decouple packet capture from slower database writes and expose application queue pressure. |
| MySQL | Stores packet metadata, DNS observations, traffic aggregates, and enrichment results. |
| Dashboard API | Serves interface, host, packet, runtime capture, and API performance data. |

## Capture and persistence metrics

The `/api/metrics` endpoint reports process-local counters:

- Captured packets and bytes observed by Scapy.
- Packets successfully queued for persistence.
- Packets successfully committed to MySQL.
- Packets rejected because the application packet queue was full.
- Rolling 60-second capture and database-persistence rates.

The application queue-drop counter is not a measurement of NIC, driver, libpcap, or kernel capture drops. Those require operating-system or capture-library statistics and should be reported separately.

Counters reset when the NetworkAnalyzer process restarts. The database remains the source of historical packet totals.

## Dashboard API latency

The same endpoint reports request count, recent average latency, p50, p95, maximum latency, and status-code counts per API route. Latency is measured inside the Python HTTP handler using a monotonic clock.

The metrics endpoint excludes its own requests to avoid a self-referential measurement. Up to the most recent 1,000 request durations are retained per route in memory; metrics are reset on process restart.

## Operational interpretation

- Compare captured PPS with persisted PPS over several minutes. A persistent gap can indicate queueing, parsing, or database-write pressure.
- Check application queue-drop rate. A nonzero value means the bounded packet queue filled and rejected packets.
- Use p95 rather than average latency alone when describing dashboard responsiveness.
- Run a representative workload for at least 10–15 minutes before quoting a sustained rate. Include the test duration and traffic conditions when publishing results.
