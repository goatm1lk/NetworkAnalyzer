
import threading

from sniffer import start_continuous_capture, get_capture_interfaces
from trafficAnalytics import run_analytics


def main():
    interfaces = get_capture_interfaces()
    print(f"Found interfaces to monitor: {interfaces}")

    analytics_stop = threading.Event()

    analytics_thread = threading.Thread(
        target=run_analytics,
        args=(analytics_stop,),
        name="TrafficAnalytics",
        daemon=False,
    )

    analytics_thread.start()

    try:
        start_continuous_capture(interfaces)

    finally:
        print("[SHUTDOWN] Stopping analytics worker...")

        analytics_stop.set()
        analytics_thread.join()

        print("[COMPLETE] NetworkAnalyzer stopped.")


if __name__ == "__main__":
    main()
