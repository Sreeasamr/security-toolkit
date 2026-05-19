# 🛡️ Security Toolkit by Sreevasa M R

> A collection of Python-based offensive security tools for **authorized penetration testing and ethical hacking**.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![CEH](https://img.shields.io/badge/Author-CEH%20v12%20Certified-red?style=flat-square)

---

## ⚠️ Disclaimer

> These tools are intended **strictly for authorized security testing, CTF competitions, and educational purposes only**.  
> Unauthorized use against systems you do not own or have explicit permission to test is **illegal**.  
> The author is not responsible for any misuse.

---

## 🧰 Tools

| Tool | Description |
|------|-------------|
| [`port_scanner.py`](port_scanner.py) | Multi-threaded TCP port scanner with banner grabbing |
| [`password_generator.py`](password_generator.py) | Cryptographically secure password & passphrase generator |
| [`dir_bruteforcer.py`](dir_bruteforcer.py) | Web directory and file brute-forcer with extension support |
| [`subdomain_enum.py`](subdomain_enum.py) | DNS-based subdomain enumerator with HTTP reachability check |

---

## 🔧 Requirements

```bash
# Python 3.8+ required
pip install requests
```

---

## 🚀 Usage

### 1. Port Scanner
```bash
# Scan common ports
python port_scanner.py -t 192.168.1.1 --top

# Scan a port range
python port_scanner.py -t example.com -p 1-1024

# Scan specific ports with banner grabbing
python port_scanner.py -t 10.0.0.1 -p 80,443,8080,3306 --banners
```

### 2. Password Generator
```bash
# Generate a single strong password
python password_generator.py

# Generate 5 passwords of length 20
python password_generator.py -l 20 -n 5

# Generate a memorable passphrase
python password_generator.py --passphrase --words 5

# No symbols (for systems that don't allow them)
python password_generator.py -l 16 --no-symbols
```

### 3. Directory Brute-Forcer
```bash
# Basic scan
python dir_bruteforcer.py -u http://example.com -w wordlist.txt

# Scan with file extensions
python dir_bruteforcer.py -u http://example.com -w wordlist.txt -e php,html,txt

# Increase threads for faster scan
python dir_bruteforcer.py -u http://example.com -w wordlist.txt --threads 20
```

### 4. Subdomain Enumerator
```bash
# Basic enumeration
python subdomain_enum.py -d example.com -w wordlist.txt

# With HTTP reachability check + save output
python subdomain_enum.py -d example.com -w wordlist.txt --http -o results.txt
```

---

## 👤 About the Author

**Sreevasa M R** — Cybersecurity Analyst | Ethical Hacker | Penetration Tester

- 🎓 BCA in Cybersecurity — JAIN University, Bangalore (CGPA: 9.3)
- 🏆 Certified Ethical Hacker (CEH v12) — EC-Council
- 🏆 Web Application Penetration Tester (WAPT)
- 🥇 Dell Technologies Hall of Fame — Responsible Disclosure
- 🥇 Achmea Hall of Fame — Responsible Disclosure
- 🥇 ESET Security Acknowledgement
- 🏆 1st Place — CTF, Hacker School 2023
- 🏆 2nd Place — CTF, Hackathon 2023

📧 sreevasarao@gmail.com

---

## 📄 License

MIT License — free to use for authorized testing and educational purposes.
