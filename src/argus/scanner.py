import platform
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from dataclasses import dataclass
import json
from pathlib import Path
from .database import VulnerabilityDatabase

@dataclass
class ScanResult:
    "Represent the result of scanning a single port"
    port: int
    service: str
    product: str | None = None
    version: str | None = None

@dataclass
class ScanReport:
    "Represent the complete result of a scan"
    target: str
    scan_time: str
    open_ports: list[ScanResult]
    vulnerabilities: list[Vulnerability]

def report_to_dict(report):
    "Convert a ScanReport into a dictionary"
    return {
        "target": report.target,
        "scan_time": report.scan_time,
        "open_ports": [
            {
                "port": result.port,
                "service": result.service,
                "product": result.product,
                "version": result.version
            }
            for result in report.open_ports
        ],
        "vulnerabilities": [
            {
                "id": vulnerability.id,
                "title": vulnerability.title,
                "severity": vulnerability.severity,
                "confidence": vulnerability.confidence,
                "risk_score": vulnerability.risk_score,
                "match_type": vulnerability.match_type,
                "description": vulnerability.description,
                "evidence": vulnerability.evidence,
                "references": vulnerability.references
            }
            for vulnerability in report.vulnerabilities
        ],
        "risk_summary": calculate_risk_summary(report.vulnerabilities)
    }

@dataclass
class Vulnerability:
    "Represent a detected vulnerability"
    id: str
    title: str
    severity: str
    confidence: str
    risk_score: int
    match_type: str
    description: str
    evidence: str
    references: list[str]

def calculate_risk_score(severity):
    """Convert vulnerability severity into a numeric risk score."""

    scores = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
    }

    if not severity:
        return 0

    return scores.get(severity.lower(), 0)

def calculate_risk_summary(vulnerabilities):
    """Count vulnerabilities by severity."""

    summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for vulnerability in vulnerabilities:
        severity = vulnerability.severity.strip().capitalize()

        if severity in summary:
            summary[severity] += 1

    return summary



def check_vulnerabilities(scan_result):
    """Check a scan result against known vulnerability rules."""

    vulnerabilities = []

    if not scan_result.product or not scan_result.version:
        return vulnerabilities

    database = VulnerabilityDatabase("argus.db")
    vulnerability_data = database.load()

    for item in vulnerability_data:
        affected_products = item.get("affected_products", [])

        if affected_products:
            product_match = any(
                product_info["product"].lower()
                == scan_result.product.lower()
                and version_matches_product(
                    scan_result.version,
                    product_info,
                )
                for product_info in affected_products
            )
        else:
            product_match = (
                item["product"].lower()
                == scan_result.product.lower()
                and version_matches(
                    scan_result.version,
                    item["affected_versions"],
                )
            )

        if product_match:
            vulnerabilities.append(
                Vulnerability(
                    id=item["id"],
                    title=item["title"],
                    severity=item["severity"],
                    confidence=item["confidence"],
                    risk_score=calculate_risk_score(
                        item["severity"]
                    ),
                    match_type="version_match",
                    description=item["description"],
                    evidence=(
                        f"Detected {scan_result.product} "
                        f"{scan_result.version} on port "
                        f"{scan_result.port}"
                    ),
                    references=item["references"],
                )
            )

    return vulnerabilities



def compare_versions(version_a, version_b):
    "Compare two software versions"
    def normalize(version):
        parts = re.findall(r"\d+", version)
        return [int(part) for part in parts]
    a = normalize(version_a)
    b = normalize(version_b)
    max_length = max(len(a), len(b))
    a += [0] * (max_length - len(a))
    b += [0] * (max_length - len(b))
    if a < b:
        return -1
    if a > b:
        return 1
    return 0

def version_matches(version, affected_versions):
    """Check whether a version matches affected version rules."""

    if not affected_versions:
        return False

    for rule in affected_versions:
        if rule.startswith(">="):
            required_version = rule[2:]
            if compare_versions(version, required_version) < 0:
                return False

        elif rule.startswith("<="):
            required_version = rule[2:]
            if compare_versions(version, required_version) > 0:
                return False

        elif rule.startswith(">"):
            required_version = rule[1:]
            if compare_versions(version, required_version) <= 0:
                return False

        elif rule.startswith("<"):
            required_version = rule[1:]
            if compare_versions(version, required_version) >= 0:
                return False

        else:
            if compare_versions(version, rule) != 0:
                return False

    return True

def version_matches_product(version, product_info):
    """Check whether a version matches an NVD affected product."""

    product_version = product_info["version"]

    # Exact version match
    if product_version != "*":
        return compare_versions(version, product_version) == 0

    # Check lower version boundary
    version_start = product_info.get("version_start")

    if version_start:
        comparison = compare_versions(version, version_start)

        if product_info["start_including"] == 1:
            if comparison < 0:
                return False
        else:
            if comparison <= 0:
                return False

    # Check upper version boundary
    version_end = product_info.get("version_end")

    if version_end:
        comparison = compare_versions(version, version_end)

        if product_info["end_including"] == 1:
            if comparison > 0:
                return False
        else:
            if comparison >= 0:
                return False

    return True

def get_system_info():
    "Collect basic info about taregt"
    return {"system": platform.system(),
            "release": platform.release(),
            "vesion": platform.version(),
            "machine": platform.machine(),
            "hostname": platform.node()}

def scan_port(target_ip, port, timeout=1):
    """Check whether a TCP port is open."""

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        try:
            result = sock.connect_ex((target_ip, port))
            return port if result == 0 else None

        finally:
            sock.close()

    except OSError:
        return None

def scan_range(target_ip, ports, max_threads=100):
    """Scan a range of TCP ports using multiple threads."""

    open_ports = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(scan_port, target_ip, port): port
            for port in ports
        }

        for future in as_completed(futures):
            try:
                result = future.result()

                if result is not None:
                    open_ports.append(result)

            except OSError:
                continue

    return sorted(open_ports)

def parse_port_range(port_range_str):
    """Parse and validate ports and port ranges."""

    def validate_port(port):
        port = int(port)

        if port < 1 or port > 65535:
            raise ValueError(
                f"Invalid port: {port}. "
                "Port must be between 1 and 65535."
            )

        return port

    if "," in port_range_str:
        ports = []

        for part in port_range_str.split(","):
            part = part.strip()

            if not part:
                raise ValueError("Invalid empty port.")

            if "-" in part:
                start, end = part.split("-", 1)

                start = validate_port(start)
                end = validate_port(end)

                if start > end:
                    raise ValueError(
                        f"Invalid port range: {start}-{end}."
                    )

                ports.extend(range(start, end + 1))

            else:
                ports.append(validate_port(part))

        return sorted(set(ports))

    if "-" in port_range_str:
        start, end = port_range_str.split("-", 1)

        start = validate_port(start)
        end = validate_port(end)

        if start > end:
            raise ValueError(
                f"Invalid port range: {start}-{end}."
            )

        return list(range(start, end + 1))

    return [validate_port(port_range_str)]

def grab_banner(target_ip, port, timeout=2):
    "Attemp to retrieve a service banner from an open TCP port"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        banner = sock.recv(1024)
        return banner.decode(errors="ignore").strip()
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    finally:
        sock.close()

def detect_ftp(target_ip, port=21, timeout=2):
    "Detect an FTP sevice and return its banner"
    banner = grab_banner(target_ip, port, timeout)
    if banner:
        banner_lower = banner.lower()
        if "ftp" in banner_lower or "vsftpd" in banner_lower:
         return banner
    return None

def detect_ssh(target_ip, port=22, timeout=2):
    "Detect an SSH sevice and return its banner"
    banner = grab_banner(target_ip, port, timeout)
    if banner and banner.startswith("SSH-"):
        return banner
    return None

def detect_telnet(target_ip, port=23, timeout=2):
    "Detect a Telnet sevice"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        response = sock.recv(1024)
        if not response:
            return None
        
        if b"\xff" in response:
            return "Telnet"
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    finally:
        sock.close()

def detect_smtp(target_ip, port=25, timeout=2):
    "Detect an SMTP sevice and return its banner"
    banner = grab_banner(target_ip, port, timeout)
    if banner:
        banner_lower = banner.lower()
        if "smtp" in banner_lower or "postfix" in banner_lower:
            return banner
    return None

def extract_version(service, banner):
    """Extract product and version information from a service banner."""

    if not banner:
        return None, None

    if service == "FTP":
        patterns = [
            (r"vsftpd[ /]?(\d+\.\d+(?:\.\d+)?)", "vsFTPd"),
            (r"ProFTPD[ /]?(\d+\.\d+(?:\.\d+)?)", "ProFTPD"),
            (r"Pure-FTPd[ /]?(\d+\.\d+(?:\.\d+)?)", "Pure-FTPd"),
        ]

        for pattern, product in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)

            if match:
                return product, match.group(1)

    if service == "SSH":
        patterns = [
            (r"OpenSSH[_ /](\d+\.\d+(?:p\d+)?)", "OpenSSH"),
            (r"dropbear[_ /-](\d{4}\.\d+)", "Dropbear"),
            (r"libssh[_ /-](\d+\.\d+\.\d+)", "libssh"),
        ]

        for pattern, product in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)

            if match:
                return product, match.group(1)

    if service == "SMTP":
        patterns = [
            (r"Postfix(?:[ /-])?(\d+\.\d+(?:\.\d+)?)?", "Postfix"),
            (r"Exim[ /-]?(\d+\.\d+(?:\.\d+)?)", "Exim"),
            (r"Sendmail[ /-]?(\d+\.\d+(?:\.\d+)?)", "Sendmail"),
        ]

        for pattern, product in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)

            if match:
                return product, match.group(1)

    return None, None

def extract_http_version(server):
    "Extract product and version information from an HTTP server header"
    if not server:
        return None, None
    match = re.search(r"^([A-Za-z0-9._-]+)/(\d+\.\d+(?:\.\d+)?)", server)
    if match :
        product = match.group(1)
        version = match.group(2)
        return product, version
    return None, None

def detect_service(target_ip, port, timeout=2):
    "Detect the service running on an open TCP port"

    ftp_banner = detect_ftp(target_ip, port, timeout)
    if ftp_banner:
        product, version = extract_version("FTP", ftp_banner)
        return ScanResult(port=port, service="FTP", product=product, version=version)
    
    ssh_banner = detect_ssh(target_ip, port, timeout)
    if ssh_banner:
        product, version = extract_version("SSH", ssh_banner)
        return ScanResult(port=port, service="SSH", product=product, version=version)
    
    telnet_service = detect_telnet(target_ip, port, timeout)
    if telnet_service:
        return ScanResult(port=port, service="Telnet")

    smtp_banner = detect_smtp(target_ip, port, timeout)
    if smtp_banner:
        product, version = extract_version("SMTP", smtp_banner)
        return ScanResult(port=port, service="SMTP", product=product, version=version)

    response = probe_http(target_ip, port, timeout)
    server = extract_http_server(response)
    if server:
        product, version = extract_http_version(server)
        return ScanResult(port=port, service="HTTP", product=product, version=version)

    banner = grab_banner(target_ip, port, timeout)
    if banner:
        return ScanResult(port=port, service="Unknown")
    return ScanResult(port=port, service="Unknown")

def probe_http(target_ip, port, timeout=2):
    "Send a basic HTTP request and return the response"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        requst = (f"GET / HTTP/1.0\r\n"
                  f"Host: {target_ip}\r\n"
                  f"\r\n")
        sock.sendall(requst.encode())
        response = sock.recv(1024)
        return response.decode(errors="ignore")
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    finally:
        sock.close()

def probe_http_method(target_ip, port, method, timeout=2):
    "Send a specific HTTP method and return the response"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        request = (f"{method} / HTTP/1.0\r\n"
                   f"Host: {target_ip}\r\n"
                   f"\r\n")
        sock.sendall(request.encode())
        response = sock.recv(4096)
        return response.decode(errors="ignore")
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    finally:
        sock.close()

def extract_http_server(response):
    "Extract the server header from an HTTP response"
    if not response:
        return None
    lines = response.splitlines()
    for line in lines:
        line = str(line).strip()
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()
    return None
