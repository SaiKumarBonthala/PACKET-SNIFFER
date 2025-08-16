# scapy_test.py
import os
import sys

print("--- System & Scapy Diagnostic Test (v2) ---")
print(f"Python Version: {sys.version}")

# Step 1: Check for Admin/Root Privileges
try:
    is_admin = (os.getuid() == 0)
except AttributeError:
    import ctypes
    is_admin = (ctypes.windll.shell32.IsUserAnAdmin() != 0)

if not is_admin:
    print("\n[FAIL] ❌ Script is not running with Administrator/Root privileges.")
    print("This is required for packet sniffing. Please close this window and re-run as an Administrator.")
    input("Press Enter to exit.")
    sys.exit()

print("\n[PASS] ✅ Running with Administrator privileges.")

# Step 2: Check for Scapy Installation
try:
    from scapy.all import get_if_list, conf
    print("[PASS] ✅ Scapy library is installed.")
    
    # --- MODIFIED ---
    # This section is now compatible with older Scapy versions.
    if hasattr(conf, 'pcap_provider'):
        print(f"       Scapy is using: {conf.pcap_provider.__name__}")
    else:
        print("       (Note: Running an older Scapy version)")

except ImportError:
    print("\n[FAIL] ❌ Scapy is not installed. Please run: pip install scapy")
    input("Press Enter to exit.")
    sys.exit()

# Step 3: Check for Network Interfaces (The MOST IMPORTANT TEST)
try:
    interfaces = get_if_list()
    if not interfaces:
        print("\n[FAIL] ❌ Scapy could not find any network interfaces.")
        print("       This is the main problem. It proves Npcap is not installed correctly.")
        print("       Please reinstall Npcap and be sure to check the 'WinPcap API-compatible Mode' box.")
        input("Press Enter to exit.")
        sys.exit()
    
    print("\n[PASS] ✅ Scapy found the following interfaces:")
    for iface in interfaces:
        print(f"       - {iface}")
except Exception as e:
    print(f"\n[FAIL] ❌ An error occurred while listing interfaces: {e}")
    input("Press Enter to exit.")
    sys.exit()

print("\n--- Final Conclusion ---")
print("Your system appears to be correctly configured for packet sniffing.")
print("The main application should now work.")
input("Press Enter to exit.")