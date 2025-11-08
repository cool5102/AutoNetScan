#!/usr/bin/env python3
"""
AutoNetScan - Multi-threaded Network Scanner with GUI prompt
Author: Dilshad (https://github.com/cool5102/Dilshad)
Description:
    Scans a CIDR range for active hosts and open ports.
    If no network argument is provided, a popup asks to:
      - Enter network manually (CIDR)
      - Auto-detect device IP and scan local /24
Usage:
    python autonet_scan.py 192.168.1.0/24
    OR
    python autonet_scan.py    # will show GUI/console prompt
"""

import ipaddress
import socket
import csv
import os
import sys
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# Try to import tkinter for popup; if not available, we'll use console fallback.
try:
    import tkinter as tk
    from tkinter import simpledialog, messagebox
    TK_AVAILABLE = True
except Exception:
    TK_AVAILABLE = False

# ----------------------------------------------
# CONFIGURABLE DEFAULTS
# ----------------------------------------------
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 8080]
DEFAULT_THREADS = 100
TIMEOUT = 0.8  # seconds

PORT_SERVICE_MAP = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NETBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    8080: "HTTP-ALT"
}

# ----------------------------------------------
# PORT SCANNING FUNCTION
# ----------------------------------------------
def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            if s.connect_ex((ip, port)) == 0:
                return True
    except Exception:
        pass
    return False


def scan_host(ip, ports):
    open_ports = []
    for port in ports:
        if scan_port(ip, port):
            service = PORT_SERVICE_MAP.get(port, "")
            open_ports.append(f"{port}({service})" if service else str(port))
    return ip, open_ports


def write_report(results, network):
    os.makedirs("results", exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"results/scan_{network.replace('/', '_')}_{ts}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "network", "ip", "open_ports"])
        writer.writerows(results)
    return filename


# ----------------------------------------------
# UI / Input helpers
# ----------------------------------------------
def detect_local_ip():
    """Return the primary LAN IP for the current machine (best-effort)."""
    try:
        # connect UDP to external IP to get outbound interface IP - no packets sent
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        # fallback: hostname resolution (may return 127.0.0.1)
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return None


def ask_network_gui():
    """Show a simple GUI prompt: Manual input or Auto-detect local /24."""
    root = tk.Tk()
    root.withdraw()  # hide main window

    # Ask user choice via messagebox (Yes = Auto-detect, No = Manual)
    msg = ("Choose scan option:\n\n"
           "Yes  → Auto-detect local device IP and scan local /24\n"
           "No   → Enter a network or CIDR manually (e.g., 192.168.1.0/24 or 192.168.1.5/32)\n"
           "Cancel → Exit")
    res = messagebox.askyesnocancel("AutoNetScan - Scan Option", msg)

    if res is None:
        # Cancel
        return None
    if res is True:
        # Auto-detect
        ip = detect_local_ip()
        if not ip:
            messagebox.showerror("Error", "Unable to detect local IP.")
            return None
        # Assume /24 for auto-scan (common home/office netmask). If user wants different, they can enter manually.
        network = ".".join(ip.split(".")[:3]) + ".0/24"
        messagebox.showinfo("Auto-detected", f"Detected IP: {ip}\nScanning network: {network}")
        return network
    else:
        # Manual entry
        user_input = simpledialog.askstring("Manual input", "Enter network in CIDR (e.g., 192.168.1.0/24) or single host (192.168.1.5/32):")
        if not user_input:
            return None
        return user_input.strip()


def ask_network_console():
    """Console fallback for headless environments."""
    print("\nAutoNetScan - No network argument provided.")
    print("Choose option:")
    print("  1) Auto-detect local device IP and scan local /24")
    print("  2) Enter network manually (CIDR)")

    choice = input("Enter 1 or 2 (or q to quit): ").strip().lower()
    if choice == "q":
        return None
    if choice == "1":
        ip = detect_local_ip()
        if not ip:
            print("Could not detect local IP automatically.")
            return None
        network = ".".join(ip.split(".")[:3]) + ".0/24"
        print(f"Detected IP: {ip} -> Scanning {network}")
        return network
    elif choice == "2":
        user_input = input("Enter network in CIDR (e.g., 192.168.1.0/24) or host (192.168.1.5/32): ").strip()
        return user_input if user_input else None
    else:
        print("Invalid choice.")
        return None


def choose_network_interactive():
    """Try GUI first; fallback to console."""
    if TK_AVAILABLE:
        try:
            return ask_network_gui()
        except Exception:
            # in case tkinter errors out, fallback to console
            return ask_network_console()
    else:
        return ask_network_console()


# ----------------------------------------------
# Argument parsing
# ----------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="AutoNetScan - Multi-threaded Network Scanner")
    parser.add_argument("network", nargs="?", help="CIDR notation, e.g., 192.168.1.0/24 (optional - will prompt if omitted)")
    parser.add_argument("--ports", help="Comma-separated ports to scan", default=None)
    parser.add_argument("--threads", help="Number of concurrent threads (default 100)", type=int, default=DEFAULT_THREADS)
    return parser.parse_args()


# ----------------------------------------------
# MAIN EXECUTION LOGIC
# ----------------------------------------------
def main():
    args = parse_args()

    # If network not provided as argument, ask interactively (GUI or console)
    if not args.network:
        network_input = choose_network_interactive()
        if not network_input:
            print("No network chosen. Exiting.")
            sys.exit(0)
    else:
        network_input = args.network

    # Validate network_input
    try:
        net = ipaddress.ip_network(network_input, strict=False)
    except Exception as e:
        print(f"Invalid network/CIDR: {e}")
        sys.exit(1)

    # Parse ports
    if args.ports:
        try:
            ports = [int(x.strip()) for x in args.ports.split(",") if x.strip().isdigit()]
            if not ports:
                ports = DEFAULT_PORTS
        except Exception:
            ports = DEFAULT_PORTS
    else:
        ports = DEFAULT_PORTS

    hosts = [str(ip) for ip in net.hosts()]
    max_threads = min(args.threads, max(1, len(hosts)))

    print(f"\n[*] Starting scan for {network_input} ({len(hosts)} hosts)")
    print(f"[*] Ports: {ports}")
    print(f"[*] Threads: {max_threads}\n")

    results = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_host, ip, ports): ip for ip in hosts}
        for future in as_completed(futures):
            ip = futures[future]
            try:
                ip, open_ports = future.result()
                if open_ports:
                    print(f"[+] {ip} -> {', '.join(open_ports)}")
                results.append([ts, network_input, ip, ";".join(open_ports)])
            except Exception as e:
                results.append([ts, network_input, ip, f"error:{e}"])

    report_file = write_report(results, str(network_input))
    print(f"\n[✓] Scan complete. Report saved: {report_file}\n")


if __name__ == "__main__":
    main()
