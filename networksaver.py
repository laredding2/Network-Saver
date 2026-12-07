#!/usr/bin/env python3
"""
Network Saver - ping-sweeps a network (e.g. 192.168.1.0/24) and saves
responding hosts to a SQLite database. Standard library only.
Only scan networks you own or have permission to scan.
"""

import ipaddress
import platform
import queue
import re
import socket
import sqlite3
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

DB_PATH = "network_scan.db"
IS_WINDOWS = platform.system() == "Windows"


def ping(ip):
    """Return True if the host replies to a single ping."""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", "1000", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
    result = subprocess.run(cmd, capture_output=True, text=True, creationflags=flags)
    # Windows can return 0 for "unreachable", so also check for a TTL in the reply
    return result.returncode == 0 and "ttl=" in result.stdout.lower()


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def get_mac_table():
    """Read {ip: mac} from the system ARP cache."""
    flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True, creationflags=flags).stdout
    pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+).*?(([0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})", re.I)
    return {m[1]: m[2].replace("-", ":").lower() for m in pattern.finditer(out)}


def local_network():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))  # no packets are sent
        return str(ipaddress.ip_network(s.getsockname()[0] + "/24", strict=False))


def save_results(network, hosts):
    with sqlite3.connect(DB_PATH) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS hosts (
            id INTEGER PRIMARY KEY, scanned_at TEXT, network TEXT,
            ip TEXT, hostname TEXT, mac TEXT)""")
        stamp = datetime.now().isoformat(timespec="seconds")
        db.executemany("INSERT INTO hosts (scanned_at, network, ip, hostname, mac) VALUES (?, ?, ?, ?, ?)",
                       [(stamp, network, *h) for h in hosts])


class ScannerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Scanner")
        self.geometry("620x450")
        self.msgs = queue.Queue()

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Network:").pack(side="left")
        self.net_var = tk.StringVar(value=local_network())
        ttk.Entry(top, textvariable=self.net_var, width=20).pack(side="left", padx=6)
        self.scan_btn = ttk.Button(top, text="Scan", command=self.start_scan)
        self.scan_btn.pack(side="left")

        self.progress = ttk.Progressbar(self)
        self.progress.pack(fill="x", padx=8)

        self.tree = ttk.Treeview(self, columns=("IP", "Hostname", "MAC"), show="headings")
        for col in ("IP", "Hostname", "MAC"):
            self.tree.heading(col, text=col)
        self.tree.pack(fill="both", expand=True, padx=8, pady=8)

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(self, textvariable=self.status).pack(fill="x", padx=8, pady=(0, 8))

        self.after(100, self.poll)

    def start_scan(self):
        try:
            net = ipaddress.ip_network(self.net_var.get().strip(), strict=False)
        except ValueError as e:
            messagebox.showerror("Invalid network", str(e))
            return
        ips = [str(ip) for ip in net.hosts()]
        self.tree.delete(*self.tree.get_children())
        self.progress.configure(maximum=len(ips), value=0)
        self.scan_btn.configure(state="disabled")
        self.status.set(f"Scanning {len(ips)} addresses...")
        threading.Thread(target=self.scan, args=(str(net), ips), daemon=True).start()

    def scan(self, network, ips):
        def check(ip):
            alive = ping(ip)
            self.msgs.put(("progress", None))
            return ip if alive else None

        with ThreadPoolExecutor(max_workers=64) as pool:
            alive = [ip for ip in pool.map(check, ips) if ip]
            names = list(pool.map(get_hostname, alive))

        macs = get_mac_table()
        hosts = [(ip, name, macs.get(ip, "")) for ip, name in zip(alive, names)]
        save_results(network, hosts)
        self.msgs.put(("done", hosts))

    def poll(self):
        while not self.msgs.empty():
            kind, data = self.msgs.get()
            if kind == "progress":
                self.progress.step(1)
            else:
                for host in data:
                    self.tree.insert("", "end", values=host)
                self.status.set(f"Found {len(data)} host(s) - saved to {DB_PATH}")
                self.scan_btn.configure(state="normal")
        self.after(100, self.poll)


if __name__ == "__main__":
    ScannerApp().mainloop()
