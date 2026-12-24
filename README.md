# 🛡️ Anti-Spyware Scanner (V9)

A defensive cybersecurity tool built in Python to detect spyware indicators, suspicious processes, persistence mechanisms, and malicious file patterns.

## ✨ Features
- **IOC Matching:** Fast `O(1)` lookup for malicious domains (including subdomains & IDNA), IPv4/IPv6 addresses, CIDR subnets, and SHA-256 hashes.
- **Defanged IOC Support:** Automatically normalizes defanged indicators (e.g., `evil[.]com`, `hxxp://`).
- **Live System Scanning:** Inspects running processes and active network connections using `psutil`.
- **Behavioral Heuristics:** Flags processes executing from commonly abused directories (`Temp`, `Downloads`, `Public`) and suspicious command-line patterns (e.g., encoded PowerShell, LOLBins).
- **Windows Persistence Check:** Scans Registry `Run` / `RunOnce` startup entries.
- **YARA Integration:** Scans files and running executables against custom YARA rules.
- **Modern GUI & CLI:** Includes both a command-line interface and a dark-mode desktop GUI (`customtkinter`).
- **Atomic Reporting:** Generates structured UTC-timestamped JSON reports.

## 🚀 Installation

1. Clone the repository:
   ```bash
   git clone [https://github.com/Abdellatif1337/AntiSpyware-Scanner.git](https://github.com/Abdellatif1337/AntiSpyware-Scanner.git)
   cd AntiSpyware-Scanner
