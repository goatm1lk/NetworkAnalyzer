# main.py
import threading

from trackBandwidth import track_all_bandwidth
from sniffer import start_continuous_capture, get_capture_interfaces


def bandwidth_loop():
    """Repeats your existing 5-second bandwidth sample forever in the background."""
    while True:
        try:
            history = track_all_bandwidth(interval_seconds=1, duration_seconds=5)
            print(history)  # swap for a DB insert later if you want it stored too
        except Exception as e:
            print(f"[ERROR] Bandwidth tracking failed: {e}")


def main():
    interfaces = get_capture_interfaces()
    print(f"Found interfaces to monitor: {interfaces}")

    # Background thread: dies automatically when the program exits.
    threading.Thread(target=bandwidth_loop, daemon=True).start()

    # Blocks until Ctrl+C, then stops the sniffers and flushes the DB queue.
    start_continuous_capture(interfaces)

    print("\n[COMPLETE] Capture stopped.")


if __name__ == "__main__":
    main()