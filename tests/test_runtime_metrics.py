import unittest
import uuid

from backend.runtime_metrics import (
    get_api_metrics,
    get_capture_metrics,
    record_api_request,
    record_packet,
    record_persisted,
)


class RuntimeMetricsTests(unittest.TestCase):
    def test_capture_and_persistence_counters(self):
        iface = "test-" + uuid.uuid4().hex[:8]
        record_packet(iface, 1200, queued=True)
        record_packet(iface, 800, dropped=True)

        # Packet tuple fields used by the sniffer: iface at index 1,
        # packet length at index 8.
        record_persisted([(None, iface, None, None, None, None, None, None, 1200)])

        item = next(
            row for row in get_capture_metrics()["interfaces"]
            if row["interface"] == iface
        )
        self.assertEqual(item["captured_packets"], 2)
        self.assertEqual(item["queued_packets"], 1)
        self.assertEqual(item["persisted_packets"], 1)
        self.assertEqual(item["queue_dropped_packets"], 1)
        self.assertEqual(item["captured_bytes"], 2000)
        self.assertEqual(item["persisted_bytes"], 1200)
        self.assertEqual(item["queue_drop_rate_percent"], 50.0)

    def test_api_latency_percentiles(self):
        endpoint = "/api/test-" + uuid.uuid4().hex[:8]
        for duration in (1, 2, 3, 4, 100):
            record_api_request(endpoint, duration, 200)

        stats = get_api_metrics()["endpoints"][endpoint]
        self.assertEqual(stats["request_count"], 5)
        self.assertEqual(stats["sample_count"], 5)
        self.assertEqual(stats["avg_ms_recent"], 22.0)
        self.assertEqual(stats["p95_ms_recent"], 100.0)
        self.assertEqual(stats["max_ms_recent"], 100.0)
        self.assertEqual(stats["status_counts"]["200"], 5)


if __name__ == "__main__":
    unittest.main()
