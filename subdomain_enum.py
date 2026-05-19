#!/usr/bin/env python3
"""
Subdomain Enumerator
--------------------
Author : Sreevasa M R
GitHub : github.com/sreevasamr
About  : Discovers subdomains of a target domain using DNS resolution
         against a wordlist. Optionally checks HTTP/HTTPS reachability.

Usage examples:
  python subdomain_enum.py -d example.com -w wordlist.txt
  python subdomain_enum.py -d example.com -w wordlist.txt --http
  python subdomain_enum.py -d example.com -w wordlist.txt --threads 50 -o results.txt
"""

import socket
import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

BANNER = r"""
  ____        _         _                       _       
 / ___| _   _| |__   __| | ___  _ __ ___   __ _(_)_ __  
 \___ \| | | | '_ \ / _` |/ _ \| '_ ` _ \ / _` | | '_ \ 
  ___) | |_| | |_) | (_| | (_) | | | | | | (_| | | | | |
 |____/ \__,_|_.__/ \__,_|\___/|_| |_| |_|\__,_|_|_| |_|
  _____                    
 | ____|_ __  _   _ _ __ ___  
 |  _| | '_ \| | | | '_ ` _ \ 
 | |___| | | | |_| | | | | | |
 |_____|_| |_|\__,_|_| |_| |_|

  By Sreevasa M R | Ethical Use Only
"""


def resolve_subdomain(subdomain: str, domain: str) -> dict | None:
    """Try to resolve a subdomain via DNS."""
    fqdn = f"{subdomain}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return {"fqdn": fqdn, "ip": ip}
    except socket.gaierror:
        return None


def check_http(fqdn: str, timeout: float = 4.0) -> str:
    """Check HTTP/HTTPS status for a resolved subdomain."""
    if not REQUESTS_AVAILABLE:
        return ""
    for scheme in ["https", "http"]:
        try:
            r = requests.get(f"{scheme}://{fqdn}", timeout=timeout,
                             verify=False, allow_redirects=True)
            return f"{scheme.upper()} {r.status_code}"
        except Exception:
            continue
    return "No HTTP"


def load_wordlist(path: str) -> list[str]:
    """Load subdomain wordlist."""
    try:
        with open(path, "r", errors="ignore") as f:
            return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {path}")
        sys.exit(1)


def scan_subdomains(domain: str, wordlist_path: str, threads: int,
                    check_web: bool, output_file: str | None):
    """Run subdomain enumeration."""
    print(BANNER)
    print(f"  Target   : {domain}")
    print(f"  Wordlist : {wordlist_path}")
    print(f"  Threads  : {threads}")
    print(f"  HTTP Check: {'Yes' if check_web else 'No'}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 65)

    words = load_wordlist(wordlist_path)
    found = []
    start = time.time()

    print(f"  {'SUBDOMAIN':<40} {'IP':<18} {'HTTP'}")
    print(f"  {'-'*39} {'-'*17} {'-'*15}")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(resolve_subdomain, w, domain): w for w in words}
        for future in as_completed(futures):
            result = future.result()
            if result:
                http_status = ""
                if check_web:
                    http_status = check_http(result["fqdn"])
                found.append({**result, "http": http_status})
                fqdn = result["fqdn"]
                ip = result["ip"]
                print(f"  {fqdn:<40} {ip:<18} {http_status}")

    elapsed = time.time() - start
    print("-" * 65)
    print(f"  Scan complete in {elapsed:.1f}s")
    print(f"  Found : {len(found)} subdomain(s) out of {len(words)} tried")

    if output_file and found:
        with open(output_file, "w") as f:
            f.write(f"# Subdomain Enumeration Results\n")
            f.write(f"# Target: {domain}\n")
            f.write(f"# Date  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            for r in sorted(found, key=lambda x: x["fqdn"]):
                f.write(f"{r['fqdn']},{r['ip']},{r.get('http', '')}\n")
        print(f"  Results saved to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Enumerator by Sreevasa M R",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-d", "--domain", required=True,
                        help="Target domain (e.g. example.com)")
    parser.add_argument("-w", "--wordlist", required=True,
                        help="Path to subdomain wordlist")
    parser.add_argument("--threads", type=int, default=30,
                        help="Number of threads (default: 30)")
    parser.add_argument("--http", action="store_true",
                        help="Check HTTP/HTTPS reachability for found subdomains")
    parser.add_argument("-o", "--output", default=None,
                        help="Save results to a file (CSV format)")

    args = parser.parse_args()

    if args.http and not REQUESTS_AVAILABLE:
        print("[!] --http requires the 'requests' library: pip install requests")
        sys.exit(1)

    scan_subdomains(
        domain=args.domain,
        wordlist_path=args.wordlist,
        threads=args.threads,
        check_web=args.http,
        output_file=args.output
    )


if __name__ == "__main__":
    main()
