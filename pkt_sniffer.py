import tkinter as tk
from tkinter import messagebox, Toplevel, Listbox, MULTIPLE
import webbrowser
import secrets

DEVELOPER_PASSWORD = "admin@12345"

def open_project_info():
    html = """
    <html><head><title>Project Info</title></head><body>
    <h1>Network Packet Sniffer</h1>
    <table border="1">
        <tr><th>Project Name</th><td>Network Packet Sniffer</td></tr>
        <tr><th>Description</th><td>Captures and filters network packets</td></tr>
        <tr><th>Start Date</th><td>2024-01-01</td></tr>
        <tr><th>End Date</th><td>2024-06-30</td></tr>
        <tr><th>Status</th><td>Completed</td></tr>
    </table><br>
    <h2>Developers</h2>
    <table border="1"><tr><th>Name</th><th>Email</th></tr>
        <tr><td>N Kaushal</td><td>kaushalbsrkv@gmail.com</td></tr>
        <tr><td>B Navya</td><td>badamnavyasribala@gmail.com</td></tr>
        <tr><td>Likitha</td><td>likithaghyd@gmail.com</td></tr>
        <tr><td>Sai Kumar</td><td>22r11a6206@gcet.edu.in</td></tr>
    </table><br>
    <h2>Company</h2>
    <table border="1"><tr><th>Company Name</th><th>Company Email</th></tr>
        <tr><td>Supraja Technologies</td><td>contact@suprajatechnologies.com</td></tr>
    </table>
    </body></html>
    """
    with open("project_info.html", "w") as f:
        f.write(html)
    webbrowser.open("project_info.html")

def verify_password(callback):
    def check():
        if entry.get() == DEVELOPER_PASSWORD:
            win.destroy()
            callback()
        else:
            error_lbl.config(text="Incorrect password, try again")

    win = Toplevel(root)
    win.title("Password")
    win.geometry("250x120")
    tk.Label(win, text="Enter the password").pack(pady=5)
    entry = tk.Entry(win, show="*")
    entry.pack()
    error_lbl = tk.Label(win, text="", fg="red")
    error_lbl.pack()
    tk.Button(win, text="OK", command=check).pack(pady=5)
    win.grab_set()

def start_sniffing(): messagebox.showinfo("Sniffing", "Packet sniffing started.")
def stop_sniffing(): messagebox.showinfo("Sniffing", "Packet sniffing stopped.")
def view_logs(): messagebox.showinfo("Logs", "Log data with timestamps.")
def captured_data(): messagebox.showinfo("Captured", "Captured packet data.")
def identified_anomalies(): messagebox.showinfo("Anomalies", "No anomalies detected.")
def incident_report(): messagebox.showinfo("Report", "Incident report details.")
def generate_password():
    pwd = secrets.token_hex(4)
    password_var.set(pwd)

def apply_filters():
    selected = [filter_listbox.get(i) for i in filter_listbox.curselection()]
    messagebox.showinfo("Selected Filters", ", ".join(selected))

# === MAIN WINDOW ===
root = tk.Tk()
root.title("Packet Sniffer GUI")
root.geometry("1000x750")
root.resizable(False, False)

# === Background Image ===
bg = tk.PhotoImage(file=r"C:\Users\Navya\Downloads\supraja project\packet_sniffer\packet_sniffer\dist\background.png")  # Make sure this image is present
canvas = tk.Canvas(root, width=1000, height=750)
canvas.pack(fill="both", expand=True)
canvas.create_image(0, 0, image=bg, anchor="nw")

# === Project Title with Red Background ===
canvas.create_rectangle(200, 30, 800, 100, fill="#d62828", outline="")
canvas.create_text(500, 65, text="Network Packet Sniffer", font=("Helvetica", 30, "bold"), fill="white")

# === Red Button Style ===
button_style = {
    "bg": "#d62828", "fg": "white",
    "font": ("Helvetica", 12, "bold"),
    "width": 20, "height": 2,
    "bd": 0,
    "activebackground": "#b71c1c"
}

# === Project Info Button ===
tk.Button(root, text="Project Info", command=open_project_info, **button_style).place(x=400, y=110)

# === Filter Selection ===
tk.Button(root, text="Select Filter", command=apply_filters, **button_style).place(x=400, y=170)

filters = ["All", "tcp port 80", "tcp port 443", "udp", "icmp", "smtp", "ftp"]
filter_listbox = Listbox(root, selectmode=MULTIPLE, exportselection=False, height=7,
                         font=("Helvetica", 11), selectbackground="#d62828", selectforeground="white",
                         width=25)
for f in filters:
    filter_listbox.insert(tk.END, f)
filter_listbox.place(x=390, y=220)

# === Button Layout in 2 Rows ===
buttons = [
    ("Start Sniffing", lambda: verify_password(start_sniffing)),
    ("Stop Sniffing", lambda: verify_password(stop_sniffing)),
    ("View Logs", lambda: verify_password(view_logs)),
    ("Captured Data", lambda: verify_password(captured_data)),
    ("Identified Anomalies", identified_anomalies),
    ("Incident Report", incident_report),
    ("Generate Password", generate_password)
]

positions = [
    (150, 420), (390, 420), (630, 420),
    (150, 500), (390, 500), (630, 500),
    (390, 580)  # center bottom
]

for (label, action), (x, y) in zip(buttons, positions):
    tk.Button(root, text=label, command=action, **button_style).place(x=x, y=y)

# === Password Display ===
password_var = tk.StringVar()
tk.Entry(root, textvariable=password_var, font=("Helvetica", 12), justify="center", width=25).place(x=390, y=630)

root.mainloop()
