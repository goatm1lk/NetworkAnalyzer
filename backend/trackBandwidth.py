import psutil
import time

def track_all_bandwidth(interval_seconds=1, duration_seconds=5):
    """
    Tracks ALL network interfaces simultaneously in a single loop.
    """
    print(f"Tracking all interfaces for {duration_seconds} seconds...\n")
    
    # 1. Get initial baseline counters for ALL interfaces at once
    prev_counters = psutil.net_io_counters(pernic=True)
    prev_time = time.time()
    
    # Structure history to hold separate lists for each interface
    # e.g., {"eth0": [...], "wlan0": [...]}
    history = {iface: [] for iface in prev_counters.keys()}

    # Calculate total loops
    loops = int(duration_seconds / interval_seconds)
    
    for _ in range(loops):
        time.sleep(interval_seconds)
        
        # 2. Capture current counters for ALL interfaces and the exact timestamp
        curr_counters = psutil.net_io_counters(pernic=True)
        current_time = time.time()
        elapsed_time = current_time - prev_time
        timestamp_str = time.strftime('%H:%M:%S', time.localtime(current_time))
        
        print(f"--- Time: [{timestamp_str}] ---")
        
        # 3. Loop through the interfaces that exist in both snapshots
        for iface in curr_counters:
            if iface in prev_counters:
                # Calculate the byte delta for this specific interface
                delta_rx = curr_counters[iface].bytes_recv - prev_counters[iface].bytes_recv
                delta_tx = curr_counters[iface].bytes_sent - prev_counters[iface].bytes_sent
                
                # 4. Convert to Mbps
                rx_mbps = (delta_rx * 8) / (elapsed_time * 1_000_000)
                tx_mbps = (delta_tx * 8) / (elapsed_time * 1_000_000)
                
                # Save data point under this interface's history
                history[iface].append({
                    "timestamp": timestamp_str,
                    "download_mbps": round(rx_mbps, 2),
                    "upload_mbps": round(tx_mbps, 2)
                })
                
                print(f"Interface: {iface:<10} | Down: {rx_mbps:>6.2f} Mbps | Up: {tx_mbps:>6.2f} Mbps")
        
        print() # Clean spacing between intervals
        
        # 5. Rotate variables for the next loop interval
        prev_counters = curr_counters
        prev_time = current_time
        
    return history
