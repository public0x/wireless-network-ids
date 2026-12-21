"""Wireless Network Intrusion Detection System (WNIDS).

Passive 802.11 management-frame monitoring with a Tkinter interface.
Use only on networks and radio environments you are authorised to monitor.
"""
import queue
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from scapy.all import Dot11, Dot11Beacon, Dot11Deauth, Dot11Elt, conf, sniff


alerts = []
trusted_aps = {}
trusted_aps_lock = threading.Lock()
alert_queue = queue.Queue()
seen_alerts = set()
seen_alerts_lock = threading.Lock()

sniff_thread = None
stop_sniffing_event = threading.Event()


def get_available_interfaces():
    """Return wireless/monitor interfaces known to Scapy."""
    try:
        interfaces = []
        for iface in conf.ifaces.values():
            name = getattr(iface, "name", "")
            lowered = name.lower()
            if name and (
                lowered.startswith(("wlan", "wlp", "wlx"))
                or "mon" in lowered
                or getattr(iface, "flags", 0) & 0x10000
            ):
                interfaces.append(name)
        return sorted(set(interfaces))
    except Exception as exc:
        messagebox.showerror("Interface Error", f"Could not retrieve interfaces: {exc}")
        return []


def check_monitor_mode(interface):
    """Check monitor mode without passing user input through a shell."""
    try:
        result = subprocess.run(
            ["iwconfig", interface],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return "Mode:Monitor" in output.replace(" ", "")
    except (OSError, subprocess.TimeoutExpired):
        return False


def enqueue_alert(message, color="black"):
    """Queue UI work; this function may be called from the capture thread."""
    alert_queue.put(("alert", message, color))


def update_gui(alert_text, color="black"):
    """Update the alert view. Called only by Tkinter's main thread."""
    listbox.config(state=tk.NORMAL)
    listbox.insert(tk.END, alert_text + "\n", color)
    listbox.yview(tk.END)
    listbox.config(state=tk.DISABLED)


def clear_alerts():
    """Clear visible alerts and duplicate-suppression state."""
    listbox.config(state=tk.NORMAL)
    listbox.delete("1.0", tk.END)
    listbox.config(state=tk.DISABLED)
    alerts.clear()
    with seen_alerts_lock:
        seen_alerts.clear()


def add_trusted_ap_gui():
    def save_ap():
        ssid = ssid_entry.get().strip()
        bssid = bssid_entry.get().strip().upper()
        if not ssid or not bssid:
            messagebox.showerror("Input Error", "SSID and BSSID cannot be empty.")
            return
        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", bssid):
            messagebox.showerror(
                "Input Error", "Use the BSSID format XX:XX:XX:XX:XX:XX."
            )
            return
        with trusted_aps_lock:
            trusted_aps[ssid] = bssid
        enqueue_alert(f"Trusted AP added: SSID='{ssid}', BSSID={bssid}", "blue")
        ap_window.destroy()

    ap_window = tk.Toplevel(root)
    ap_window.title("Add Trusted AP")
    tk.Label(ap_window, text="SSID:").pack(pady=5)
    ssid_entry = tk.Entry(ap_window, width=30)
    ssid_entry.pack(pady=5)
    tk.Label(ap_window, text="BSSID (XX:XX:XX:XX:XX:XX):").pack(pady=5)
    bssid_entry = tk.Entry(ap_window, width=30)
    bssid_entry.pack(pady=5)
    tk.Button(
        ap_window, text="Add AP", command=save_ap,
        bg="green", fg="white"
    ).pack(pady=10)


def publish_once(message, color):
    """Suppress repeated identical alerts during one monitoring session."""
    with seen_alerts_lock:
        if message in seen_alerts:
            return
        seen_alerts.add(message)
    enqueue_alert(message, color)


def detect_attack(pkt):
    """Analyse a captured packet without touching Tkinter widgets."""
    timestamp = time.strftime("%H:%M:%S")

    if pkt.haslayer(Dot11Deauth):
        mac = getattr(pkt, "addr2", None) or "unknown"
        publish_once(f"Deauthentication frame observed from {mac} at {timestamp}", "red")
        return

    if not pkt.haslayer(Dot11Beacon):
        return

    try:
        ssid_element = pkt.getlayer(Dot11Elt)
        ssid = ssid_element.info.decode(errors="replace") if ssid_element else ""
        bssid = (pkt[Dot11].addr2 or "").upper()
        if not ssid or not bssid:
            return

        with trusted_aps_lock:
            expected_bssid = trusted_aps.get(ssid)

        if expected_bssid and expected_bssid != bssid:
            publish_once(
                f"Possible rogue AP: SSID='{ssid}', BSSID={bssid} "
                f"(expected {expected_bssid}) at {timestamp}",
                "orange",
            )
        elif expected_bssid is None:
            publish_once(
                f"Unknown AP: SSID='{ssid}', BSSID={bssid} at {timestamp}",
                "purple",
            )
    except (AttributeError, IndexError, UnicodeError):
        # Malformed or incomplete beacon data should not terminate monitoring.
        return


def process_alert_queue():
    """Drain capture-thread events on the Tkinter main thread."""
    try:
        while True:
            event_type, message, color = alert_queue.get_nowait()
            if event_type == "alert":
                alerts.append(message)
                update_gui(message, color)
            elif event_type == "error":
                update_gui(f"Sniffing error: {message}", "red")
                messagebox.showerror("Sniffing Error", message)
            elif event_type == "stopped":
                update_gui("Monitoring stopped.", "blue")
                start_button.config(state=tk.NORMAL)
                stop_button.config(state=tk.DISABLED)
    except queue.Empty:
        pass
    root.after(100, process_alert_queue)


def run_sniff_loop(interface):
    """Capture in short intervals so stop requests work even when traffic is quiet."""
    try:
        while not stop_sniffing_event.is_set():
            sniff(
                iface=interface,
                prn=detect_attack,
                store=False,
                timeout=1,
                stop_filter=lambda _packet: stop_sniffing_event.is_set(),
            )
    except Exception as exc:
        alert_queue.put(("error", str(exc), "red"))
    finally:
        alert_queue.put(("stopped", "", "blue"))


def start_sniff():
    global sniff_thread
    interface = interface_var.get().strip()

    if not interface or interface.startswith("Select or Type"):
        messagebox.showerror("Error", "Please select or enter a wireless interface.")
        return

    if sniff_thread and sniff_thread.is_alive():
        messagebox.showinfo("Info", "Sniffing is already active.")
        return

    if not check_monitor_mode(interface):
        proceed = messagebox.askyesno(
            "Monitor Mode Warning",
            f"Could not confirm monitor mode for '{interface}'. Start monitoring anyway?"
        )
        if not proceed:
            return

    clear_alerts()
    update_gui(f"Monitoring on {interface}...", "blue")
    stop_sniffing_event.clear()

    sniff_thread = threading.Thread(
        target=run_sniff_loop, args=(interface,), daemon=True
    )
    sniff_thread.start()
    start_button.config(state=tk.DISABLED)
    stop_button.config(state=tk.NORMAL)


def stop_sniff():
    if sniff_thread and sniff_thread.is_alive():
        stop_sniffing_event.set()
        update_gui("Stopping monitoring...", "blue")
    else:
        messagebox.showinfo("Info", "Sniffing is not active.")


def main():
    global root, interface_var, start_button, stop_button, listbox

    root = tk.Tk()
    root.title("Wireless Intrusion Detection - Deauth & Rogue AP")
    root.geometry("800x600")

    control_frame = tk.Frame(root, padx=10, pady=10)
    control_frame.pack(fill=tk.X)

    tk.Label(control_frame, text="Wireless Interface:").grid(
        row=0, column=0, padx=5, pady=5, sticky=tk.W
    )
    interface_var = tk.StringVar()
    interface_entry = ttk.Combobox(
        control_frame, textvariable=interface_var, width=30
    )
    interface_entry["values"] = get_available_interfaces()
    interface_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
    interface_entry.set("Select or Type Interface (e.g., wlan0mon)")

    button_frame = tk.Frame(control_frame)
    button_frame.grid(row=1, column=0, columnspan=2, pady=10)

    start_button = tk.Button(
        button_frame, text="Start Monitoring", command=start_sniff,
        bg="green", fg="white", width=15
    )
    start_button.pack(side=tk.LEFT, padx=5)

    stop_button = tk.Button(
        button_frame, text="Stop Monitoring", command=stop_sniff,
        bg="red", fg="white", width=15, state=tk.DISABLED
    )
    stop_button.pack(side=tk.LEFT, padx=5)

    tk.Button(
        button_frame, text="Clear Alerts", command=clear_alerts,
        bg="blue", fg="white", width=15
    ).pack(side=tk.LEFT, padx=5)

    tk.Button(
        button_frame, text="Add Trusted AP", command=add_trusted_ap_gui,
        bg="darkgreen", fg="white", width=15
    ).pack(side=tk.LEFT, padx=5)

    tk.Label(root, text="Alerts:").pack(
        padx=10, pady=(0, 5), anchor=tk.W
    )
    listbox = scrolledtext.ScrolledText(
        root, width=90, height=25, wrap=tk.WORD, state=tk.DISABLED,
        bg="#F0F0F0", fg="black"
    )
    listbox.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)

    listbox.tag_config("red", foreground="red")
    listbox.tag_config("orange", foreground="orange")
    listbox.tag_config("purple", foreground="purple")
    listbox.tag_config("blue", foreground="blue")

    root.after(100, process_alert_queue)
    root.mainloop()


if __name__ == "__main__":
    main()
