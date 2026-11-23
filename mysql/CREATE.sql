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
    KEY idx_captured_at (captured_at)
) ENGINE=InnoDB;

-- Add more indexes (e.g. on src, dst) only when you actually query by them;
-- every extra index slows down inserts.

-- Retention example (run on a schedule, in chunks so it doesn't lock the table):
-- DELETE FROM packets WHERE captured_at < UTC_TIMESTAMP() - INTERVAL 14 DAY LIMIT 50000;