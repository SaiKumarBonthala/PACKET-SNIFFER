# sniffer_backend.py
# This file contains the core logic for packet sniffing and anomaly detection.

import os
import socket
import threading
import time
from collections import defaultdict

# Attempt to import scapy, provide a helpful error if it's missing.
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    print("ERROR: Scapy library not found.")
    print("Please install it by running: pip install scapy")
    import sys
    sys.exit(1)

# --- Configuration ---
# Set the absolute path for storing logs and incident reports.
# Using a raw string (r"...") is important on Windows to handle backslashes.
DATA_DIRECTORY = r"C:\Users\Navya\Downloads\New folder22\New folder\packet_sniffer\packet_sniffer\data"

# --- Anomaly Detection Configuration ---
potential_scans = defaultdict(lambda: defaultdict(list))
SCAN_THRESHOLD_COUNT = 15  # Number of unique ports to trigger an alert
SCAN_THRESHOLD_TIME = 10   # Time window in seconds for the scan detection

# --- Core Sniffer Logic ---
class PacketSniffer:
    """Handles the backend packet sniffing in a separate thread."""
    def __init__(self, packet_handler, incident_handler, error_handler):
        self.sniffing_active = False
        self.stop_event = threading.Event()
        self.thread = None
        self.log_file_path = None
        
        # Callbacks to update the GUI
        self.packet_handler = packet_handler
        self.incident_handler = incident_handler
        self.error_handler = error_handler
        
        # Create the data directory if it doesn't exist
        try:
            if not os.path.exists(DATA_DIRECTORY):
                os.makedirs(DATA_DIRECTORY, exist_ok=True)
        except OSError as e:
            # Handle potential errors like permission denied when creating the directory
            self.error_handler(
                "Directory Creation Error",
                f"Could not create the data directory:\n{DATA_DIRECTORY}\n\n"
                f"Please ensure you have write permissions to this location.\n\n"
                f"Error: {e}"
            )


    def _sniff_loop(self, iface, filter_expr):
        """The main sniffing loop that runs in the background."""
        try:
            sniff(
                iface=iface,
                prn=self.process_packet, 
                filter=filter_expr if filter_expr != "All" else "",
                stop_filter=lambda p: self.stop_event.is_set(),
                store=False
            )
        except (PermissionError, OSError) as e:
            # This is the most common error type
            self.error_handler(
                "FATAL PERMISSION ERROR",
                f"Scapy cannot access the network adapter '{iface}'.\n\n"
                "SOLUTION: Please run this script with Administrator/root privileges.\n\n"
                f"Details: {e}"
            )
        except Exception as e:
            # Catch any other unexpected errors from Scapy
            self.error_handler(
                "UNEXPECTED SNIFFER ERROR",
                f"An unexpected error occurred in the sniffing thread.\n\n"
                f"Adapter: {iface}\nFilter: {filter_expr}\n"
                f"Error: {e}"
            )
        finally:
            self.sniffing_active = False

    def process_packet(self, packet):
        """Processes each packet, logs it, and checks for anomalies."""
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            if packet.haslayer(TCP):
                self._detect_port_scan(packet, src_ip, dst_ip, timestamp)

            protocol = packet.getlayer(IP).proto
            protocol_names = {1: "ICMP", 6: "TCP", 17: "UDP"}
            protocol_name = protocol_names.get(protocol, "Other")

            log_entry = f"[{timestamp}] {protocol_name}: {src_ip} -> {dst_ip}"
            if packet.haslayer(TCP) or packet.haslayer(UDP):
                log_entry += f" (Ports: {packet.sport} -> {packet.dport})\n"
            else:
                log_entry += "\n"
            
            self.packet_handler(log_entry) # Send to GUI
            self._write_to_log_file(log_entry)

    def _detect_port_scan(self, packet, src_ip, dst_ip, timestamp):
        """Simple logic to detect a potential port scan."""
        current_time = time.time()
        dst_port = packet[TCP].dport
        potential_scans[src_ip][dst_ip].append((dst_port, current_time))
        
        # Filter out old records
        scan_records = potential_scans[src_ip][dst_ip]
        potential_scans[src_ip][dst_ip] = [
            (p, ts) for p, ts in scan_records if current_time - ts < SCAN_THRESHOLD_TIME
        ]
        
        if len(set(p for p, ts in potential_scans[src_ip][dst_ip])) >= SCAN_THRESHOLD_COUNT:
            report = self._generate_incident_report(src_ip, dst_ip, timestamp)
            self.incident_handler(report)
            potential_scans[src_ip][dst_ip] = [] # Reset after reporting

    def _generate_incident_report(self, src_ip, dst_ip, timestamp):
        """Creates a formatted string for an incident report and saves it."""
        report = (
            f"--- INCIDENT REPORT ---\n"
            f"Timestamp: {timestamp}\n"
            f"Anomaly: Potential Port Scan Detected\n"
            f"Source IP: {src_ip}\n"
            f"Destination IP: {dst_ip}\n"
            f"Description: A high number of unique ports were targeted in a short time.\n"
            f"--- END OF REPORT ---\n"
        )
        # Save the report to the configured data directory
        report_path = os.path.join(DATA_DIRECTORY, f"incident_{timestamp.replace(':', '-')}.txt")
        with open(report_path, "w") as f:
            f.write(report)
        return report

    def _write_to_log_file(self, data):
        """Appends a line of data to the current session's log file."""
        if self.log_file_path:
            with open(self.log_file_path, "a") as file:
                file.write(data)

    def start(self, iface, filter_expr):
        """Starts the sniffing thread."""
        if self.sniffing_active:
            return
        self.sniffing_active = True
        self.stop_event.clear()
        timestamp = time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime())
        # Use os.path.join to create a robust file path
        self.log_file_path = os.path.join(DATA_DIRECTORY, f"capture_{timestamp}.txt")
        self.thread = threading.Thread(target=self._sniff_loop, args=(iface, filter_expr))
        self.thread.daemon = True # Allows main app to exit even if thread is running
        self.thread.start()

    def stop(self):
        """Stops the sniffing thread."""
        if not self.sniffing_active:
            return
        self.stop_event.set()
        self.thread.join(timeout=1)
        self.sniffing_active = False
