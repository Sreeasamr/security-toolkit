#!/usr/bin/env python3
"""
Directory Brute-Forcer
----------------------
Author : Sreevasa M R
GitHub : github.com/sreevasamr
About  : Discovers hidden directories and files on web servers by trying
         wordlist entries against a target URL.

Usage examples:
  python dir_bruteforcer.py -u http://example.com -w wordlist.txt
  python dir_bruteforcer.py -u http://example.com -w wordlist.txt -e php,html,txt
  python dir_bruteforcer.py -u http://example.com -w wordlist.txt --threads 20
"""

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urljoin

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[!] 'requests' library not found. Install it: pip install requests")
    sys.exit(1)

BANNER = r"""
  ____  _       ____             _       
 |  _ \(_)_ __ | __ ) _ __ _   _| |_ ___ 
 | | | | | '__||  _ \| '__| | | | __/ _ \
 | |_| | | |   | |_) | |  | |_| | ||  __/
 |____/|_|_|   |____/|_|   \__,_|\__\___|
  _____                    _             
 |  ___|__  _ __ ___ ___  | |_ ___ _ __ 
 | |_ / _ \| '__/ __/ _ \ | __/ _ \ '__|
 |  _| (_) | | | (_|  __/ | ||  __/ |   
 |_|  \___/|_|  \___\___|  \__\___|_|   

  By Sreevasa M R | Ethical Use Only
"""

# Status codes to consider as "found"
FOUND_CODES = {200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405}

STATUS_LABELS = {
    200: "OK", 201: "Created", 204: "No Content",
    301: "Moved Permanently", 302: "Found", 307: "Temp Redirect",
    308: "Perm Redirect", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 500: "Server Error"
}


def check_url(session: requests.Session, url: str, timeout: float = 5.0) -> dict | None:
    """Send GET request and return result if interesting."""
    try:
        response = session.get(url, timeout=timeout, allow_redirects=False, verify=False)
        if response.status_code in FOUND_CODES:
            return {
                "url": url,
                "status": response.status_code,
                "label": STATUS_LABELS.get(response.status_code, "?"),
                "size": len(response.content)
            }
    except requests.exceptions.ConnectionError:
        pass
    except requests.exceptions.Timeout:
        pass
    except Exception:
        pass
    return None


def load_wordlist(path: str) -> list[str]:
    """Load wordlist from file."""
    try:
        with open(path, "r", errors="ignore") as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        return words
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {path}")
        sys.exit(1)


def build_urls(base_url: str, words: list[str], extensions: list[str]) -> list[str]:
    """Build full URL list from words and extensions."""
    if not base_url.endswith("/"):
        base_url += "/"
    urls = []
    for word in words:
        urls.append(urljoin(base_url, word))
        urls.append(urljoin(base_url, word + "/"))
        for ext in extensions:
            urls.append(urljoin(base_url, f"{word}.{ext}"))
    return urls


def run_scan(target: str, wordlist_path: str, extensions: list[str],
             threads: int, timeout: float, user_agent: str):
    """Run the directory brute-force scan."""
    print(BANNER)
    print(f"  Target    : {target}")
    print(f"  Wordlist  : {wordlist_path}")
    print(f"  Extensions: {', '.join(extensions) if extensions else 'none'}")
    print(f"  Threads   : {threads}")
    print(f"  Started   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 65)
    print(f"  {'STATUS':<8} {'SIZE':<10} URL")
    print(f"  {'-'*7} {'-'*9} {'-'*40}")

    words = load_wordlist(wordlist_path)
    urls = build_urls(target, words, extensions)
    found = []
    scanned = 0

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})

    start = time.time()

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check_url, session, url, timeout): url for url in urls}
        for future in as_completed(futures):
            scanned += 1
            result = future.result()
            if result:
                found.append(result)
                code = result["status"]
                label = result["label"]
                size = f"{result['size']} B"
                url = result["url"]
                print(f"  [{code} {label:<14}] {size:<10} {url}")

    elapsed = time.time() - start
    print("-" * 65)
    print(f"  Scan complete in {elapsed:.1f}s")
    print(f"  Scanned  : {scanned} URLs | Found: {len(found)}")


def main():
    parser = argparse.ArgumentParser(
        description="Directory Brute-Forcer by Sreevasa M R",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-u", "--url", required=True,
                        help="Target URL (e.g. http://example.com)")
    parser.add_argument("-w", "--wordlist", required=True,
                        help="Path to wordlist file")
    parser.add_argument("-e", "--extensions", default="",
                        help="File extensions to check, comma-separated (e.g. php,html,txt)")
    parser.add_argument("--threads", type=int, default=10,
                        help="Number of threads (default: 10)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="Request timeout in seconds (default: 5.0)")
    parser.add_argument("--user-agent", default="DirBruter/1.0 (Sreevasa Security Toolkit)",
                        help="Custom User-Agent string")

    args = parser.parse_args()

    extensions = [e.strip().lstrip(".") for e in args.extensions.split(",") if e.strip()]

    run_scan(
        target=args.url,
        wordlist_path=args.wordlist,
        extensions=extensions,
        threads=args.threads,
        timeout=args.timeout,
        user_agent=args.user_agent
    )


if __name__ == "__main__":
    main()
