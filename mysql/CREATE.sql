CREATE DATABASE IF NOT EXISTS network_capture
    CHARACTER SET utf8mb4;

USE network_capture;

CREATE TABLE IF NOT EXISTS packets (
    id          BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
    captured_at DATETIME(6)      NOT NULL,           -- UTC, microsecond precision
    iface       VARCHAR(255)     NOT NULL,
    proto       VARCHAR(8)       NOT NULL,           -- IPv4 / IPv6 / ARP / Other
    transport   VARCHAR(8)       NULL,               -- TCP / UDP / ICMP
    src         VARCHAR(45)      NULL,               -- 45 chars fits any IPv6 text form
    dst         VARCHAR(45)      NULL,
    src_port    SMALLINT UNSIGNED NULL,
    dst_port    SMALLINT UNSIGNED NULL,
    length      INT UNSIGNED     NOT NULL,
    owner VARCHAR(255) NOT NULL,
    vlan_id SMALLINT UNSIGNED NULL,
    payload_hex TEXT NULL,
    KEY idx_captured_at (captured_at)
) ENGINE=InnoDB;

-- Aggregated packet statistics, grouped by second and interface.
CREATE TABLE IF NOT EXISTS traffic_stats (
    window_start DATETIME NOT NULL,
    iface        VARCHAR(255) NOT NULL,
    proto        VARCHAR(8) NOT NULL,
    transport    VARCHAR(8) NOT NULL DEFAULT 'Other',
    vlan_id      SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    packets      BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes        BIGINT UNSIGNED NOT NULL DEFAULT 0,

    PRIMARY KEY (window_start, iface, proto, transport, vlan_id),
    KEY idx_iface_window (iface, window_start),
    KEY idx_window (window_start)
) ENGINE=InnoDB;

-- Tracks how far each analytics worker has processed the packets table.
CREATE TABLE IF NOT EXISTS analytics_state (
    consumer       VARCHAR(64) NOT NULL PRIMARY KEY,
    last_packet_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at     DATETIME(6) NOT NULL
) ENGINE=InnoDB;

-- Persisted per-minute host-to-remote-IP counts used by /api/host-destinations.
-- The analytics worker writes this table transactionally with its packet cursor.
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
) ENGINE=InnoDB;

-- Add more indexes (e.g. on src, dst) only when you actually query by them;
-- every extra index slows down inserts.

-- Retention is handled by backend/retention.py when running backend/main.py.
-- Defaults: packets, DNS, and rollup history = 3 days.
-- Override with PACKET_RETENTION_DAYS, DNS_RETENTION_DAYS,
-- STATS_RETENTION_DAYS, RETENTION_INTERVAL_SECONDS, and RETENTION_BATCH_SIZE.

CREATE TABLE IF NOT EXISTS dns_records (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(253) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    record_type VARCHAR(10) NOT NULL,
    ttl INT UNSIGNED NOT NULL DEFAULT 0,
    first_seen DATETIME(6) NOT NULL,
    last_seen DATETIME(6) NOT NULL,

    UNIQUE KEY uq_dns_mapping (domain, ip_address, record_type),
    KEY idx_dns_ip (ip_address),
    KEY idx_dns_ip_last_seen (ip_address, last_seen),
    KEY idx_dns_domain (domain),
    KEY idx_dns_last_seen (last_seen)
) ENGINE=InnoDB;


CREATE TABLE IF NOT EXISTS dns_observations (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(253) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    record_type VARCHAR(10) NOT NULL,
    ttl INT UNSIGNED NOT NULL DEFAULT 0,
    observed_at DATETIME(6) NOT NULL,

    UNIQUE KEY uq_dns_observation (
        domain,
        ip_address,
        record_type,
        observed_at
    ),

    KEY idx_dns_observation_ip_time (
        ip_address,
        observed_at
    ),

    KEY idx_dns_observation_domain (
        domain,
        observed_at
    ),
    KEY idx_dns_observed_at (observed_at)
) ENGINE=InnoDB;

-- Cached public IP enrichment. Populated by backend/ip_enrichment.py.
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
) ENGINE=InnoDB;
