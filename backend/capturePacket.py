import os
import time
import re
from multiprocessing import Process
from scapy.all import sniff,wrpcap,get_if_list


def capture_packets_on_interface(interface_name, duration_seconds=10):
    print(f"[START] Process {os.getpid()} capturing on interface: {interface_name}")
    # Define a unique file name for this interface's capture
    target_dir = os.path.join(os.getcwd(), "captures")
    os.makedirs(target_dir, exist_ok=True) # Automatically creates the folder if it doesn't exist
    
    # 2. SANITIZE THE INTERFACE NAME
    # Replaces \, :, {, and } with underscores so Windows treats it as a file, not a folder path
    safe_interface_name = re.sub(r'[\\/*?:"<>|{}]', '_', interface_name)
    
    # 3. COMBINE THEM INTO A VALID PATH
    pcap_filename = os.path.join(target_dir, f"capture_{safe_interface_name}.pcap")
    
    try:
        # sniff() blocks execution for the specified 'timeout' duration
        # store=True keeps the captured packets in a list in RAM during the capture
        packets = sniff(iface=interface_name, timeout=duration_seconds, store=True)
        if len(packets) > 0:
            wrpcap(pcap_filename, packets)
            print(f"[SUCCESS] Saved {len(packets)} packets from {interface_name} to {pcap_filename}")
        else:
             print(f"[INFO] No traffic detected on {interface_name} during capture window.")
            
    except Exception as e:
        print(f"Failure to capture packet on {interface_name} : {e}") 