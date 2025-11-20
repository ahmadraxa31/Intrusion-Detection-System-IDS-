from scapy.all import sniff, IP, TCP, Raw
from collections import defaultdict
import time
import sys
import os

# --- Configuration ---
INTERFACE = "Wi-Fi" # !!! CHANGE THIS to your network interface name (e.g., 'en0', 'wlan0', 'Ethernet')
PORT_SWEEP_THRESHOLD = 5 # Number of unique ports to consider it a sweep

# --- Detection State Tracking ---
# Tracks unique ports hit by a source IP within a short window
ip_port_counts = defaultdict(lambda: {'ports': set(), 'last_seen': time.time()})

class SimpleIDS:
    def __init__(self, interface, threshold):
        self.interface = interface
        self.threshold = threshold
        print(f"[*] Simple IDS starting on interface: {self.interface}")
        print(f"[*] Port Sweep Threshold set to: {self.threshold} unique ports")
        
        # Optionally, set Scapy logging to minimum (to suppress warnings)
        import logging
        logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    def packet_callback(self, packet):
        """Processes each captured packet and runs detection rules."""
        
        # 1. Port Sweep Detection Rule
        if packet.haslayer(IP) and packet.haslayer(TCP):
            self.detect_port_sweep(packet)
            
        # 2. Plaintext Credential Detection Rule (Simple Signature)
        if packet.haslayer(Raw):
            self.detect_plaintext_creds(packet)
            
        # Add more detection functions here (e.g., SYN Flood, unusual flags)


    def detect_port_sweep(self, packet):
        """Tracks connection attempts to detect a simple port scan."""
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport

        current_time = time.time()
        
        # Cleanup old entries (simple timeout logic - adapt as needed)
        if current_time - self.ip_port_counts[src_ip]['last_seen'] > 60:
            self.ip_port_counts[src_ip] = {'ports': set(), 'last_seen': current_time}

        # Update and check for sweep
        self.ip_port_counts[src_ip]['ports'].add(dst_port)
        self.ip_port_counts[src_ip]['last_seen'] = current_time

        if len(self.ip_port_counts[src_ip]['ports']) >= self.threshold:
            print("-" * 50)
            print(f"[!!! PORT SWEEP ALERT !!!]")
            print(f"Source IP: {src_ip} scanned {len(self.ip_port_counts[src_ip]['ports'])} unique ports.")
            print(f"Sample Ports: {list(self.ip_port_counts[src_ip]['ports'])[:5]}...")
            print("-" * 50)
            
            # Reset detection for this IP to avoid repeated alerts on the same flow
            self.ip_port_counts[src_ip] = {'ports': set(), 'last_seen': current_time}

    
    def detect_plaintext_creds(self, packet):
        """Searches for common login keywords in unencrypted traffic payloads."""
        
        # Note: This is a simple, signature-based check that only works for unencrypted traffic
        payload = str(packet[Raw].load).lower()
        keywords = ["password=", "user=", "login=", "pass="]
        
        for kw in keywords:
            if kw in payload:
                print("*" * 50)
                print(f"[!!! HIGH ALERT: PLAINTEXT CREDENTIALS FOUND !!!]")
                print(f"Source: {packet[IP].src} -> Dest: {packet[IP].dst}")
                # Print a snippet of the suspected payload
                print(f"Snippet: {payload[:250]}") 
                print("*" * 50)
                break
                
    def start_sniffing(self):
        """Starts the Scapy sniffing process."""
        try:
            # We use 'lfilter' to only capture packets that have IP and TCP/UDP layers
            sniff(iface=self.interface, prn=self.packet_callback, store=0)
        except Exception as e:
            print(f"\n[ERROR] Could not start sniffing. Do you have root/admin privileges?")
            print(f"[ERROR] Error details: {e}")
            print(f"[HINT] Try running with 'sudo python3 {os.path.basename(__file__)}'")


if __name__ == "__main__":
    # Ensure the interface is configured before running
    if INTERFACE == "eth0":
        print("[WARNING] Remember to change 'INTERFACE' variable in ids_monitor.py!")

    ids = SimpleIDS(interface=INTERFACE, threshold=PORT_SWEEP_THRESHOLD)
    ids.start_sniffing()