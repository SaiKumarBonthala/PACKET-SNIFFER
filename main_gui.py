# gui.py
# This file creates the user interface and controls the backend sniffer.

import os
import sys
import ctypes
import subprocess
import tkinter as tk
from tkinter import messagebox, scrolledtext, OptionMenu, StringVar, LabelFrame, Label

# Attempt to import Pillow, provide a helpful error if it's missing.
try:
    from PIL import Image, ImageTk
except ImportError:
    print("ERROR: Pillow library not found.")
    print("Please install it by running: pip install Pillow")
    sys.exit(1)

# Attempt to import scapy config, needed for interface list.
try:
    from scapy.all import conf
except ImportError:
    print("ERROR: Scapy library not found.")
    print("Please install it by running: pip install scapy")
    sys.exit(1)

# Import the backend logic from the other file
from backend_sniffer import PacketSniffer, DATA_DIRECTORY

# --- Main Application GUI ---
class SnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Packet Sniffer & IDS")
        self.root.geometry("800x750")
        self.root.configure(bg="black")

        self.sniffer = PacketSniffer(
            packet_handler=self.update_log_viewer,
            incident_handler=self.handle_incident,
            error_handler=self.handle_error
        )

        # --- Build UI ---
        self._create_widgets()
        self.update_status("Idle. Please select an adapter and start sniffing.", "yellow")

    def _create_widgets(self):
        """Creates and places all the GUI elements."""
        # --- Config Frame ---
        config_frame = LabelFrame(self.root, text="Configuration", bg="black", fg="white", padx=10, pady=10)
        config_frame.pack(pady=10, padx=10, fill="x")
        
        # Network Adapter Dropdown
        tk.Label(config_frame, text="Network Adapter:", bg="black", fg="white").grid(row=0, column=0, padx=5, sticky="w")
        self.selected_interface = StringVar(self.root)
        interfaces = self._get_pretty_interfaces()
        if interfaces:
            self.selected_interface.set(list(interfaces.keys())[0])
            self.if_menu = OptionMenu(config_frame, self.selected_interface, *interfaces.keys())
        else:
            self.selected_interface.set("No adapters found")
            self.if_menu = OptionMenu(config_frame, self.selected_interface, "No adapters found")
        self.if_menu.config(width=40, bg="gray30", fg="white")
        self.if_menu.grid(row=0, column=1, padx=5, sticky="w")
        
        # Filter Dropdown
        tk.Label(config_frame, text="Filter:", bg="black", fg="white").grid(row=0, column=2, padx=5, sticky="w")
        filter_options = ["All", "TCP", "UDP", "ICMP", "HTTP (port 80)", "HTTPS (port 443)"]
        self.filter_map = {"All": "", "TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "HTTP (port 80)": "tcp port 80", "HTTPS (port 443)": "tcp port 443"}
        self.selected_filter = StringVar(self.root)
        self.selected_filter.set(filter_options[0])
        self.filter_menu = OptionMenu(config_frame, self.selected_filter, *filter_options)
        self.filter_menu.config(width=20, bg="gray30", fg="white")
        self.filter_menu.grid(row=0, column=3, padx=5, sticky="w")

        # --- Control Buttons ---
        button_frame = tk.Frame(self.root, bg="black")
        button_frame.pack(pady=5)
        self.start_button = tk.Button(button_frame, text="Start Sniffing", bg="green", fg="white", font=("Arial", 12, "bold"), command=self.start_sniffing)
        self.start_button.pack(side="left", padx=10)
        self.stop_button = tk.Button(button_frame, text="Stop Sniffing", bg="red", fg="white", font=("Arial", 12, "bold"), command=self.stop_sniffing, state=tk.DISABLED)
        self.stop_button.pack(side="left", padx=10)
        
        # --- New Buttons for Info and Logs ---
        self.view_logs_button = tk.Button(button_frame, text="View Logs & Reports", bg="blue", fg="white", font=("Arial", 10, "bold"), command=self.view_logs_and_reports)
        self.view_logs_button.pack(side="left", padx=10)
        self.project_info_button = tk.Button(button_frame, text="Project Info", bg="purple", fg="white", font=("Arial", 10, "bold"), command=self.show_project_info)
        self.project_info_button.pack(side="left", padx=10)


        # --- Live Log Viewer ---
        log_frame = LabelFrame(self.root, text="Live Packet Log", bg="black", fg="white", padx=10, pady=10)
        log_frame.pack(pady=10, padx=10, fill="both", expand=True)
        self.log_viewer = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD, bg="gray10", fg="cyan", font=("Consolas", 10))
        self.log_viewer.pack(fill="both", expand=True)
        self.log_viewer.config(state=tk.DISABLED)
        
        # --- Status Bar ---
        self.status_bar = Label(self.root, text="", bd=1, relief=tk.SUNKEN, anchor=tk.W, bg="gray20", fg="white")
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def _get_pretty_interfaces(self):
        """Returns a dictionary of more readable interface names."""
        interfaces = {}
        # This function requires scapy's conf object
        for iface in conf.ifaces.values():
            if iface.ip != '127.0.0.1': # Exclude loopback
                name = f"{iface.name} ({iface.ip})"
                interfaces[name] = iface.name
        # Store this map to get the real name later
        self.interface_map = interfaces
        return self.interface_map

    # --- GUI Actions and Callbacks ---
    def show_project_info(self):
        """Displays project information in a messagebox."""
        info_text = (
            "Project: Network Packet Sniffer\n"
            "Description: Captures and analyzes network packets.\n"
            "Company: Supraja Technologies\n"
            "Contact: contact@suprajatechnologies.com\n\n"
            "Developers:\n"
            "- N Kaushal (kaushalbsrkv@gmail.com)\n"
            "- B Navya (badamnavyasribala@gmail.com)\n"
            "- Likitha (likithaghyd@gmail.com)\n"
            "- Sai Kumar (22r11a6206@gcet.edu.in)"
        )
        messagebox.showinfo(
            "Project Information",
            info_text
        )

    def view_logs_and_reports(self):
        """Opens the data directory in the system's file explorer."""
        if not os.path.exists(DATA_DIRECTORY):
            messagebox.showerror("Error", f"Directory not found:\n{DATA_DIRECTORY}\n\nStart sniffing to create it.")
            return
        
        try:
            if sys.platform == "win32":
                os.startfile(os.path.realpath(DATA_DIRECTORY))
            elif sys.platform == "darwin": # macOS
                subprocess.Popen(["open", DATA_DIRECTORY])
            else: # Linux
                subprocess.Popen(["xdg-open", DATA_DIRECTORY])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open directory:\n{e}")

    def start_sniffing(self):
        """Validates input and starts the sniffer."""
        if self.sniffer.sniffing_active:
            return
        
        pretty_name = self.selected_interface.get()
        real_iface_name = self.interface_map.get(pretty_name)
        
        if not real_iface_name:
            messagebox.showerror("Error", "Invalid network adapter selected.")
            return

        filter_expr = self.filter_map[self.selected_filter.get()]
        
        self.log_viewer.config(state=tk.NORMAL)
        self.log_viewer.delete('1.0', tk.END)
        self.log_viewer.config(state=tk.DISABLED)

        self.sniffer.start(real_iface_name, filter_expr)
        
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.if_menu.config(state=tk.DISABLED)
        self.filter_menu.config(state=tk.DISABLED)
        self.update_status(f"Sniffing on {pretty_name}...", "lime green")

    def stop_sniffing(self):
        """Stops the sniffer and resets the UI."""
        self.sniffer.stop()
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.if_menu.config(state=tk.NORMAL)
        self.filter_menu.config(state=tk.NORMAL)
        if self.sniffer.log_file_path:
            self.update_status(f"Stopped. Log saved to {self.sniffer.log_file_path}", "yellow")
        else:
            self.update_status("Stopped.", "yellow")

    def update_log_viewer(self, text):
        """Thread-safe method to add text to the live log."""
        self.root.after(0, self._insert_text, text)

    def _insert_text(self, text):
        """Helper method to be called by root.after for thread safety."""
        self.log_viewer.config(state=tk.NORMAL)
        self.log_viewer.insert(tk.END, text)
        self.log_viewer.see(tk.END) # Auto-scroll
        self.log_viewer.config(state=tk.DISABLED)

    def handle_incident(self, report):
        """Handles incident reports from the backend."""
        self.root.after(0, self._show_incident, report)

    def _show_incident(self, report):
        """Helper for showing incident info in a thread-safe way."""
        self.update_log_viewer(f"\n--- INCIDENT DETECTED ---\n{report}\n")
        messagebox.showwarning("Security Alert!", "Potential port scan detected! See log for details.")

    def handle_error(self, title, message):
        """Handles fatal errors from the backend."""
        self.root.after(0, self._show_error, title, message)

    def _show_error(self, title, message):
        """Helper for showing errors in a thread-safe way."""
        # Attempt to stop sniffing if an error occurs
        if self.sniffer.sniffing_active:
            self.stop_sniffing()
        messagebox.showerror(title, message)
        self.update_status(f"ERROR: {title}. See popup for details.", "red")

    def update_status(self, text, color):
        """Updates the text and color of the status bar."""
        self.status_bar.config(text=text, fg=color)

    def on_closing(self):
        """Ensure the sniffer thread is stopped when closing the window."""
        if self.sniffer.sniffing_active:
            self.sniffer.stop()
        self.root.destroy()

def is_admin():
    """Checks for administrator privileges on Windows."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

if __name__ == "__main__":
    # On Windows, check for admin rights first.
    if os.name == 'nt' and not is_admin():
        messagebox.showerror(
            "Administrator Privileges Required",
            "This application must be run as an administrator to capture network packets.\n\nPlease right-click the script and select 'Run as administrator'."
        )
        sys.exit(0)

    root = tk.Tk()
    app = SnifferApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()
