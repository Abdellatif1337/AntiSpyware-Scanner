import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit

try:
    import psutil
except ImportError:
    psutil = None

try:
    import winreg
except ImportError:
    winreg = None

try:
    import yara
except ImportError:
    yara = None


class AntiSpywareScannerV9:

    VERSION = "9.0"

    def __init__(self, ioc_data: dict, max_file_size_mb: int = 100, yara_rules_path: str | None = None):
        if not isinstance(max_file_size_mb, int) or max_file_size_mb <= 0:
            raise ValueError("max_file_size_mb must be a positive integer")
        if not isinstance(ioc_data, dict):
            raise ValueError("IOC database must be a JSON object")

        self.max_file_size_bytes = max_file_size_mb * 1024 * 1024
        self.alerts = {}
        self.errors = []
        self._hash_cache: dict[str, str | None] = {}
        self.yara_rules = None

        self.stats = {
            "network_lines_scanned": 0,
            "live_processes_scanned": 0,
            "live_connections_scanned": 0,
            "behavioral_checks": 0,
            "persistence_entries_scanned": 0,
            "files_discovered": 0,
            "files_scanned": 0,
            "files_skipped": 0,
            "bytes_hashed": 0,
            "yara_files_scanned": 0,
            "yara_matches": 0,
            "network_indicators_checked": 0,
            "process_indicators_checked": 0,
            "hashes_checked": 0,
            "errors": 0,
        }

        self.url_re = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
        self.domain_re = re.compile(
            r"(?<![@\w-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
        )
        self.ipv4_re = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
        self.ipv6_re = re.compile(
            r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
        )
        self.sha256_re = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
        self.path_split_re = re.compile(r"[\\/]")

        self.suspicious_path_keywords = (
            "\\appdata\\local\\temp\\",
            "\\windows\\temp\\",
            "\\users\\public\\",
            "\\downloads\\",
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
        )
        self.suspicious_cmdline_patterns = [
            (re.compile(r"-enc(odedcommand)?\b", re.IGNORECASE), "Encoded PowerShell command"),
            (re.compile(r"-w(indowstyle)?\s+hidden\b", re.IGNORECASE), "Hidden window execution"),
            (re.compile(r"-ep\s+bypass\b|-executionpolicy\s+bypass\b", re.IGNORECASE), "ExecutionPolicy bypass"),
            (re.compile(r"\b(iex|invoke-expression)\b", re.IGNORECASE), "Dynamic code execution (IEX)"),
            (re.compile(r"\b(downloadstring|downloadfile)\b", re.IGNORECASE), "Remote payload download"),
            (re.compile(r"\bcertutil\b.*-urlcache", re.IGNORECASE), "LOLBin download via certutil"),
            (re.compile(r"\bmshta\b.*https?://", re.IGNORECASE), "Remote HTA execution via mshta"),
        ]

        self.malicious_domains = set()
        self.malicious_ips = set()
        self.malicious_networks = []
        self.suspicious_processes = set()
        self.malicious_hashes = set()

        self._load_iocs(ioc_data)
        if yara_rules_path:
            self._load_yara_rules(yara_rules_path)

    # --------------------------------------------------
    # General utilities
    # --------------------------------------------------

    @staticmethod
    def utc_now():
        return datetime.now(timezone.utc).isoformat()

    def add_error(self, message):
        self.stats["errors"] += 1
        self.errors.append({"time_utc": self.utc_now(), "message": str(message)})

    @staticmethod
    def refang(value):
        value = value.strip()
        for old, new in {
            "[.]": ".", "(.)": ".", "{.}": ".",
            "hxxps://": "https://", "hxxp://": "http://",
            "[:]": ":", "[@]": "@",
        }.items():
            value = value.replace(old, new)
        return value

    @staticmethod
    def normalize_domain(value):
        if not isinstance(value, str):
            return None
        value = AntiSpywareScannerV9.refang(value).strip().lower()
        if not value:
            return None
        if "://" in value:
            try:
                value = urlsplit(value).hostname or ""
            except ValueError:
                return None
        value = value.rstrip(".")
        if value.startswith("*."):
            value = value[2:]
        try:
            value = value.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(value) > 253:
            return None
        labels = value.split(".")
        if len(labels) < 2:
            return None
        for label in labels:
            if (
                not label or len(label) > 63
                or label.startswith("-") or label.endswith("-")
                or not re.fullmatch(r"[a-z0-9-]+", label)
            ):
                return None
        return value

    @staticmethod
    def parse_ip(value):
        try:
            return ipaddress.ip_address(value)
        except (ValueError, TypeError):
            return None

    # --------------------------------------------------
    # IOC & YARA loading
    # --------------------------------------------------

    def _load_iocs(self, data):
        for key in ("malicious_domains", "malicious_ips", "suspicious_processes", "malicious_hashes"):
            if not isinstance(data.get(key, []), list):
                raise ValueError(f"IOC field '{key}' must be a JSON list")

        for raw in data.get("malicious_domains", []):
            if isinstance(raw, str):
                if d := self.normalize_domain(raw):
                    self.malicious_domains.add(d)

        for raw in data.get("malicious_ips", []):
            if not isinstance(raw, str):
                continue
            cleaned = self.refang(raw).strip()
            if "/" in cleaned:
                try:
                    self.malicious_networks.append(ipaddress.ip_network(cleaned, strict=False))
                except ValueError:
                    pass
            elif ip_obj := self.parse_ip(cleaned):
                self.malicious_ips.add(str(ip_obj))

        for raw in data.get("suspicious_processes", []):
            if isinstance(raw, str):
                if name := self.path_split_re.split(raw.strip())[-1].lower():
                    self.suspicious_processes.add(name)

        for raw in data.get("malicious_hashes", []):
            if isinstance(raw, str):
                value = raw.strip().lower()
                if self.sha256_re.fullmatch(value):
                    self.malicious_hashes.add(value)

    def _load_yara_rules(self, rules_path: str):
        if yara is None:
            self.add_error("yara-python is not installed. Run: pip install yara-python")
            return

        path = Path(rules_path)
        if not path.exists():
            self.add_error(f"YARA rules path not found: {rules_path}")
            return

        try:
            if path.is_file():
                self.yara_rules = yara.compile(filepath=str(path))
            elif path.is_dir():
                filepaths = {
                    str(p.stem): str(p)
                    for p in path.rglob("*")
                    if p.is_file() and p.suffix.lower() in {".yar", ".yara"}
                }
                if not filepaths:
                    self.add_error(f"No .yar/.yara files found in directory: {rules_path}")
                    return
                self.yara_rules = yara.compile(filepaths=filepaths)
        except yara.Error as exc:
            self.add_error(f"Failed to compile YARA rules: {exc}")

    # --------------------------------------------------
    # Alert management
    # --------------------------------------------------

    def record_alert(self, severity, category, indicator, source, detail, line_num=None, metadata=None):
        key = (category, indicator)
        now = self.utc_now()
        if key in self.alerts:
            alert = self.alerts[key]
            alert["occurrences"] += 1
            alert["last_seen_utc"] = now
            if source not in alert["sources"]:
                alert["sources"].append(source)
            if line_num is not None:
                alert["last_seen_line"] = line_num
                alert["last_seen_source"] = source
            return

        alert = {
            "severity": severity,
            "category": category,
            "indicator": indicator,
            "detail": detail,
            "occurrences": 1,
            "sources": [source],
            "first_seen_utc": now,
            "last_seen_utc": now,
        }
        if line_num is not None:
            alert["first_seen_line"] = line_num
            alert["last_seen_line"] = line_num
            alert["first_seen_source"] = source
            alert["last_seen_source"] = source
        if metadata:
            alert["metadata"] = metadata
        self.alerts[key] = alert

    # --------------------------------------------------
    # YARA Scanning (NEW IN V9)
    # --------------------------------------------------

    def _scan_file_yara(self, file_path: Path):
        if self.yara_rules is None:
            return
        try:
            if file_path.stat().st_size == 0 or file_path.stat().st_size > self.max_file_size_bytes:
                return
            self.stats["yara_files_scanned"] += 1
            matches = self.yara_rules.match(filepath=str(file_path), timeout=30)
            for match in matches:
                self.stats["yara_matches"] += 1
                severity = match.meta.get("severity", "HIGH")
                desc = match.meta.get("description", "Matched YARA rule")
                self.record_alert(
                    severity=severity,
                    category="YARA Rule Match",
                    indicator=f"{match.rule} ({file_path.name})",
                    source=str(file_path),
                    detail=desc,
                    metadata={
                        "rule": match.rule,
                        "namespace": match.namespace,
                        "tags": match.tags,
                        "meta": match.meta,
                    },
                )
        except yara.TimeoutError:
            self.add_error(f"YARA scan timed out for file: {file_path}")
        except (yara.Error, OSError) as exc:
            self.add_error(f"YARA scan error on {file_path}: {exc}")

    # --------------------------------------------------
    # Behavioral & Persistence Detection (from V8)
    # --------------------------------------------------

    def _analyze_process_behavior(self, pid, raw_name, exe_path, cmdline, username):
        self.stats["behavioral_checks"] += 1
        exe_lower = (exe_path or "").lower()
        if any(kw in exe_lower for kw in self.suspicious_path_keywords):
            self.record_alert(
                "MEDIUM", "Behavioral: Suspicious Execution Path",
                f"{raw_name} ({exe_path})", f"PID:{pid}",
                f"Process running from a commonly abused location (user={username})",
                metadata={"pid": pid, "exe": exe_path, "cmdline": cmdline, "username": username},
            )
        if cmdline:
            for pattern, reason in self.suspicious_cmdline_patterns:
                if pattern.search(cmdline):
                    self.record_alert(
                        "HIGH", "Behavioral: Suspicious Command Line",
                        f"{raw_name}: {reason}", f"PID:{pid}",
                        f"Matched pattern '{reason}' in command line",
                        metadata={"pid": pid, "exe": exe_path, "cmdline": cmdline[:500], "username": username},
                    )

    def scan_windows_persistence(self):
        if winreg is None:
            self.add_error("Windows Registry (winreg) is only available on Windows.")
            return
        run_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
        ]
        for hive, subkey_path, label in run_keys:
            try:
                with winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                            index += 1
                            self.stats["persistence_entries_scanned"] += 1
                            val_str = str(value)
                            if any(kw in val_str.lower() for kw in self.suspicious_path_keywords):
                                self.record_alert(
                                    "HIGH", "Persistence: Suspicious Startup Entry",
                                    f"{label} -> {name}", label,
                                    f"Startup entry points to a suspicious path: {val_str}",
                                    metadata={"registry_key": label, "value_name": name, "command": val_str},
                                )
                            for pattern, reason in self.suspicious_cmdline_patterns:
                                if pattern.search(val_str):
                                    self.record_alert(
                                        "CRITICAL", "Persistence: Malicious Startup Command",
                                        f"{label} -> {name}", label,
                                        f"Startup entry contains suspicious behavior ({reason})",
                                        metadata={"registry_key": label, "value_name": name, "command": val_str},
                                    )
                        except OSError:
                            break
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                self.add_error(f"Access denied reading registry key {label}: {exc}")

    # --------------------------------------------------
    # Live System & File Scanning
    # --------------------------------------------------

    def _compute_sha256_cached(self, file_path: Path) -> str | None:
        key = str(file_path)
        if key in self._hash_cache:
            return self._hash_cache[key]
        try:
            initial_size = file_path.stat().st_size
            if initial_size == 0 or initial_size > self.max_file_size_bytes:
                self._hash_cache[key] = None
                return None
            sha256 = hashlib.sha256()
            bytes_read = 0
            with file_path.open("rb") as f:
                while chunk := f.read(65536):
                    bytes_read += len(chunk)
                    if bytes_read > self.max_file_size_bytes:
                        self._hash_cache[key] = None
                        return None
                    sha256.update(chunk)
            if bytes_read != file_path.stat().st_size:
                self._hash_cache[key] = None
                return None
            digest = sha256.hexdigest()
            self.stats["bytes_hashed"] += bytes_read
            self._hash_cache[key] = digest
            return digest
        except OSError:
            self._hash_cache[key] = None
            return None

    def scan_live_processes(self, enable_behavioral: bool = False):
        if psutil is None:
            self.add_error("psutil is not installed. Run: pip install psutil")
            return
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
            self.stats["live_processes_scanned"] += 1
            try:
                info = proc.info
                pid, raw_name = info.get("pid"), info.get("name") or ""
                exe_path = info.get("exe") or ""
                cmdline = " ".join(info.get("cmdline") or [])
                username = info.get("username") or "unknown"

                proc_name = raw_name.strip().lower()
                if proc_name:
                    self.stats["process_indicators_checked"] += 1
                    if proc_name in self.suspicious_processes:
                        self.record_alert(
                            "HIGH", "Live Suspicious Process", proc_name, f"PID:{pid}",
                            f"Running process matched IOC (user={username}, exe={exe_path})",
                            metadata={"pid": pid, "exe": exe_path, "cmdline": cmdline, "username": username},
                        )

                if enable_behavioral:
                    self._analyze_process_behavior(pid, raw_name, exe_path, cmdline, username)

                if exe_path:
                    exe_file = Path(exe_path)
                    if exe_file.is_file() and not exe_file.is_symlink():
                        if file_hash := self._compute_sha256_cached(exe_file):
                            self.stats["hashes_checked"] += 1
                            if file_hash in self.malicious_hashes:
                                self.record_alert(
                                    "CRITICAL", "Live Malicious Executable Hash", file_hash, f"PID:{pid} ({exe_path})",
                                    f"Running binary matched known malicious SHA256 (process={raw_name})",
                                )
                        if self.yara_rules:
                            self._scan_file_yara(exe_file)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    def scan_live_network(self):
        if psutil is None:
            self.add_error("psutil is not installed. Run: pip install psutil")
            return
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as exc:
            self.add_error(f"Access denied reading live network connections: {exc}")
            return
        for conn in connections:
            self.stats["live_connections_scanned"] += 1
            if not conn.raddr:
                continue
            remote_ip, remote_port, pid = conn.raddr.ip, conn.raddr.port, conn.pid
            proc_name = "unknown"
            if pid:
                try:
                    proc_name = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            self.stats["network_indicators_checked"] += 1
            if matched := self.match_malicious_ip(remote_ip):
                self.record_alert(
                    "CRITICAL", "Live Network / C2 IP", remote_ip, f"PID:{pid} ({proc_name})",
                    f"Active connection to {remote_ip}:{remote_port} matched IOC: {matched}",
                    metadata={"pid": pid, "process": proc_name, "remote_ip": remote_ip, "remote_port": remote_port},
                )

    def match_malicious_domain(self, domain):
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self.malicious_domains:
                return candidate
        return None

    def match_malicious_ip(self, ip_value):
        ip_obj = self.parse_ip(ip_value)
        if ip_obj is None:
            return None
        normalized = str(ip_obj)
        if normalized in self.malicious_ips:
            return normalized
        for network in self.malicious_networks:
            if ip_obj.version == network.version and ip_obj in network:
                return str(network)
        return None

    def scan_network_log_file(self, log_path):
        path = Path(log_path)
        if not path.is_file():
            self.add_error(f"Network log not found: {log_path}")
            return
        try:
            with path.open("r", encoding="utf-8-sig", errors="replace") as file:
                for line_num, line in enumerate(file, 1):
                    self.stats["network_lines_scanned"] += 1
                    domains, ips = set(), set()
                    for match in self.url_re.findall(line):
                        try:
                            host = urlsplit(match.rstrip(".,;:!?)]}>'\"")).hostname
                            if host:
                                if ip_obj := self.parse_ip(host):
                                    ips.add(str(ip_obj))
                                elif d := self.normalize_domain(host):
                                    domains.add(d)
                        except ValueError:
                            continue
                    for m in self.ipv4_re.findall(line) + self.ipv6_re.findall(line):
                        if ip_obj := self.parse_ip(m):
                            ips.add(str(ip_obj))
                    for m in self.domain_re.findall(line):
                        if d := self.normalize_domain(m):
                            domains.add(d)

                    for d in domains:
                        self.stats["network_indicators_checked"] += 1
                        if matched := self.match_malicious_domain(d):
                            self.record_alert("CRITICAL", "Network / C2 Domain", d, str(path), f"Matched IOC: {matched}", line_num)
                    for ip in ips:
                        self.stats["network_indicators_checked"] += 1
                        if matched := self.match_malicious_ip(ip):
                            self.record_alert("CRITICAL", "Network / C2 IP", ip, str(path), f"Matched IOC: {matched}", line_num)
        except OSError as exc:
            self.add_error(f"Cannot read network log {log_path}: {exc}")

    def scan_file_hash_and_yara(self, target_path):
        path = Path(target_path)
        if not path.exists():
            self.add_error(f"Scan path does not exist: {target_path}")
            return

        files: Iterator[Path]
        if path.is_file() and not path.is_symlink():
            files = iter([path])
        elif path.is_dir():
            def _walk():
                for root, dirs, names in os.walk(path, followlinks=False):
                    dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
                    for n in names:
                        fp = Path(root) / n
                        if not fp.is_symlink() and fp.is_file():
                            yield fp
            files = _walk()
        else:
            return

        for file_path in files:
            self.stats["files_discovered"] += 1
            file_hash = self._compute_sha256_cached(file_path)
            if not file_hash:
                self.stats["files_skipped"] += 1
                continue
            self.stats["files_scanned"] += 1
            self.stats["hashes_checked"] += 1
            if file_hash in self.malicious_hashes:
                self.record_alert("CRITICAL", "Malicious File Hash", file_hash, str(file_path), "Matched known malicious SHA256 hash")
            if self.yara_rules:
                self._scan_file_yara(file_path)

    # --------------------------------------------------
    # Report generation
    # --------------------------------------------------

    def export_report(self, output_json="scan_report_v9.json"):
        alerts_list = list(self.alerts.values())
        status = "THREATS_DETECTED" if alerts_list else ("INCOMPLETE" if self.stats["errors"] else "CLEAN")
        report = {
            "scanner": {"name": "AntiSpyware Scanner", "version": self.VERSION},
            "scan_time_utc": self.utc_now(),
            "status": status,
            "summary": {
                "unique_threats": len(alerts_list),
                "total_hits": sum(a["occurrences"] for a in alerts_list),
                "total_errors": self.stats["errors"],
            },
            "statistics": self.stats,
            "alerts": alerts_list,
            "errors": self.errors,
        }

        output_path = Path(output_json)
        temp_path = None
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=output_path.parent, suffix=".tmp", delete=False
            ) as tmp:
                temp_path = Path(tmp.name)
                json.dump(report, tmp, ensure_ascii=False, indent=4)
                tmp.write("\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(temp_path, output_path)
        except OSError as exc:
            print(f"[ERROR] Cannot save report: {exc}", file=sys.stderr)
            if temp_path and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            return 1

        print("\n" + "=" * 65)
        print("ANTI-SPYWARE SCANNER V9 REPORT (YARA + BEHAVIORAL + LIVE + IOC)")
        print("=" * 65)
        print(f"Status: {status} | Unique threats: {len(alerts_list)} | Errors: {self.stats['errors']}")
        print(f"YARA files scanned: {self.stats['yara_files_scanned']} | YARA matches: {self.stats['yara_matches']}")
        print(f"Live processes: {self.stats['live_processes_scanned']} | Files hashed: {self.stats['files_scanned']}")
        print("-" * 65)
        for i, a in enumerate(alerts_list, 1):
            print(f"[{i}] {a['severity']} | {a['category']} | {a['indicator']} | x{a['occurrences']}")
        print("-" * 65)
        print(f"Detailed report saved: {output_path}")

        return 2 if status == "THREATS_DETECTED" else (1 if status == "INCOMPLETE" else 0)


def load_ioc_database(ioc_path):
    path = Path(ioc_path)
    if not path.is_file():
        raise FileNotFoundError(f"IOC database not found: {ioc_path}")
    with path.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("IOC database must contain a JSON object")
    return data


def main():
    parser = argparse.ArgumentParser(description="Anti-Spyware Scanner V9 (YARA + Behavioral + Live + IOC)")
    parser.add_argument("--iocs", required=True, help="Path to IOC JSON database")
    parser.add_argument("--yara", help="Path to a .yar file or directory of YARA rules")
    parser.add_argument("--log", help="Network log file")
    parser.add_argument("--scan-path", help="File or directory to scan using SHA256 and YARA")
    parser.add_argument("--live-processes", action="store_true", help="Scan live running processes")
    parser.add_argument("--behavioral", action="store_true", help="Enable behavioral heuristics on live processes")
    parser.add_argument("--live-network", action="store_true", help="Scan active network connections")
    parser.add_argument("--check-persistence", action="store_true", help="Scan Windows Registry Run/RunOnce keys")
    parser.add_argument("--max-size-mb", type=int, default=100, help="Max file size in MB (default: 100)")
    parser.add_argument("--out", default="scan_report_v9.json", help="Output JSON report")
    args = parser.parse_args()

    if not any([args.log, args.scan_path, args.live_processes, args.live_network, args.check_persistence]):
        parser.error("Specify at least one scan option.")

    try:
        scanner = AntiSpywareScannerV9(
            load_ioc_database(args.iocs),
            max_file_size_mb=args.max_size_mb,
            yara_rules_path=args.yara,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[FATAL ERROR] Initialization failed: {exc}", file=sys.stderr)
        return 1

    if args.live_processes or args.behavioral:
        scanner.scan_live_processes(enable_behavioral=args.behavioral)
    if args.live_network:
        scanner.scan_live_network()
    if args.check_persistence:
        scanner.scan_windows_persistence()
    if args.log:
        scanner.scan_network_log_file(args.log)
    if args.scan_path:
        scanner.scan_file_hash_and_yara(args.scan_path)

    return scanner.export_report(args.out)


if __name__ == "__main__":
    sys.exit(main())
