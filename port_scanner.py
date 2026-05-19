#!/usr/bin/env python3
"""
Port Scanner
------------
Author : Sreevasa M R
GitHub : github.com/sreevasamr
About  : Scans a target host for open TCP ports. Supports single ports,
         port ranges, and common top-ports mode.

Usage examples:
  python port_scanner.py -t 192.168.1.1 -p 1-1024
  python port_scanner.py -t example.com -p 80,443,8080
  python port_scanner.py -t 10.0.0.1 --top
"""

import socket
import argparse
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── Common ports with service names ──────────────────────────────────────────
TOP_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt2", 27017: "MongoDB"
}

BANNER = r"""
  ____            _     ____                                 
 |  _ \ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __ 
 | |_) / _ \| '__| __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 |  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |   
 |_|   \___/|_|   \__| |____/ \___\__,_|_| |_|_| |_|\___|_|   

  By Sreevasa M R | Ethical Use Only
"""


def resolve_host(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)


def scan_port(ip: str, port: int, timeout: float = 1.0) -> tuple[int, bool, str]:
    """Attempt TCP connection to a single port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            service = TOP_PORTS.get(port, "Unknown")
            return port, result == 0, service
    except Exception:
        return port, False, "Unknown"


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Try to grab a service banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(1024).decode(errors="ignore").strip()
            first_line = banner.split("\n")[0][:60]
            return first_line if first_line else ""
    except Exception:
        return ""


def parse_ports(port_arg: str) -> list[int]:
    """Parse port argument: '80', '1-1024', '80,443,8080'."""
    ports = []
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def run_scan(target: str, ports: list[int], threads: int = 100, banners: bool = False):
    """Run the port scan using a thread pool."""
    ip = resolve_host(target)
    print(BANNER)
    print(f"  Target  : {target} ({ip})")
    print(f"  Ports   : {len(ports)} port(s)")
    print(f"  Threads : {threads}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 60)

    open_ports = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, ip, p): p for p in ports}
        for future in as_completed(futures):
            port, is_open, service = future.result()
            if is_open:
                banner = ""
                if banners:
                    banner = grab_banner(ip, port)
                open_ports.append((port, service, banner))

    open_ports.sort(key=lambda x: x[0])

    if not open_ports:
        print("  No open ports found.")
    else:
        print(f"  {'PORT':<8} {'SERVICE':<16} {'BANNER'}")
        print(f"  {'-'*7} {'-'*15} {'-'*30}")
        for port, service, banner in open_ports:
            print(f"  {port:<8} {service:<16} {banner}")

    print("-" * 60)
    print(f"  Scan complete. {len(open_ports)} open port(s) found.")
    print(f"  Finished : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")


def main():
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner by Sreevasa M R",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Ports: '80', '1-1024', '80,443,8080' (default: 1-1024)")
    parser.add_argument("--top", action="store_true",
                        help="Scan top 25 common ports only")
    parser.add_argument("--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--banners", action="store_true",
                        help="Attempt to grab service banners")

    args = parser.parse_args()

    if args.top:
        ports = sorted(TOP_PORTS.keys())
    else:
        ports = parse_ports(args.ports)

    run_scan(args.target, ports, threads=args.threads, banners=args.banners)


if __name__ == "__main__":
    main()
