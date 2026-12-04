import signal
import threading

from dashboard import ensure_schema, run_dashboard
from ip_enrichment import run_enrichment
from retention import run_retention
from sniffer import get_capture_interfaces, start_continuous_capture
from trafficAnalytics import run_analytics


def main():
    interfaces = get_capture_interfaces()
    print(f"[INIT] Interfaces to monitor: {interfaces}")

    if not interfaces:
        raise RuntimeError(
            "No capture interfaces found. Check CAPTURE_INTERFACES in .env."
        )

    # Apply compatible schema additions before background workers start.
    ensure_schema()

    dashboard_stop = threading.Event()
    analytics_stop = threading.Event()
    retention_stop = threading.Event()
    enrichment_stop = threading.Event()
    capture_stop = threading.Event()

    dashboard_thread = threading.Thread(
        target=run_dashboard,
        args=(dashboard_stop,),
        name="NetworkDashboard",
        daemon=True,
    )
    analytics_thread = threading.Thread(
        target=run_analytics,
        args=(analytics_stop,),
        name="TrafficAnalytics",
        daemon=False,
    )
    retention_thread = threading.Thread(
        target=run_retention,
        args=(retention_stop,),
        name="DataRetention",
        daemon=False,
    )
    enrichment_thread = threading.Thread(
        target=run_enrichment,
        args=(enrichment_stop,),
        name="IPEnrichment",
        daemon=False,
    )

    def request_shutdown(signum, frame):
        print(f"\n[SHUTDOWN] Signal {signum} received.")
        capture_stop.set()

    signal.signal(signal.SIGINT, request_shutdown)
    signal.signal(signal.SIGTERM, request_shutdown)

    dashboard_thread.start()
    analytics_thread.start()
    retention_thread.start()
    enrichment_thread.start()

    try:
        # The sniffer owns its packet/DNS database workers and drains their
        # queues before returning.
        start_continuous_capture(interfaces, stop_event=capture_stop)
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Interrupt received.")
    finally:
        print("[SHUTDOWN] Stopping background workers...")
        capture_stop.set()
        dashboard_stop.set()
        analytics_stop.set()
        retention_stop.set()
        enrichment_stop.set()

        analytics_thread.join()
        retention_thread.join()
        enrichment_thread.join()
        dashboard_thread.join(timeout=5)

        print("[COMPLETE] NetworkAnalyzer stopped.")


if __name__ == "__main__":
    main()
