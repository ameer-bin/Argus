import socket
from .scanner import (Vulnerability,
                      ScanResult,
                      calculate_risk_score,
                      probe_http,
                      probe_http_method)
from .rules import (TELNET_EXPOSED_RULE,
                    HTTP_TRACE_RULE,
                    FTP_ANONYMOUS_LOGIN_RULE,
                    SSH_PROTOCOL_1_RULE,
                    HTTP_MISSING_SECURITY_HEADER_RULE,
                    HTTP_SERVER_DISCLOSURE_RULE,
                    create_finding)

def check_telnet_security(scan_result):
    "Check a scan result for security issues"
    findings = []
    if scan_result.service == "Telnet":
        findings.append(create_finding(TELNET_EXPOSED_RULE, f"Telnet service detected on port {scan_result.port}"))
    return findings

def check_ftp_security(target_ip, scan_result):
    "Check whether an FTP service allows anonymous login"
    findings = []
    if scan_result.service != "FTP":
        return findings

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect((target_ip, scan_result.port))
        sock.recv(1024)
        sock.sendall(b"USER anonymous\r\n")
        sock.recv(1024)
        sock.sendall(b"PASS argus@test.com\r\n")
        response = sock.recv(1024).decode(errors="ignore").strip()
        if response.startswith("230"):
            findings.append(create_finding(FTP_ANONYMOUS_LOGIN_RULE, f"Anonymous FTP login accepted on port {scan_result.port}"))
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass
    finally:
        sock.close()
    return findings

def check_ssh_security(target_ip, scan_result):
    "Check SSH service for legacy protocol support"
    findings = []
    if scan_result.service != "SSH":
        return findings
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect((target_ip, scan_result.port))
        banner = sock.recv(1024).decode(errors="ignore").strip()
        if banner.startswith("SSH-1."):
            findings.append(create_finding(SSH_PROTOCOL_1_RULE, f"SSH server on port {scan_result.port}" f"reported {banner}"))
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass
    finally:
        sock.close()
    return findings

def check_http_security(target_ip, scan_result):
    "Check HTTP service for missing security headers"
    findings = []
    if scan_result.service != "HTTP":
        return findings
    response = probe_http(target_ip, scan_result.port)
    if not response:
        return findings
    headers = {}
    for line in response.splitlines()[1:]:
        if not line.strip():
            break
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
            if "x-content-type-options" not in headers:
                findings.append(create_finding(HTTP_MISSING_SECURITY_HEADER_RULE, f"Port {scan_result.port} does not return the X-Content-Type-Options header"))
        return findings

def check_http_methods(target_ip, scan_result):
    """Check HTTP service for potentially dangerous methods."""

    findings = []

    if scan_result.service != "HTTP":
        return findings

    response = probe_http_method(
        target_ip,
        scan_result.port,
        "TRACE"
    )

    if not response:
        return findings


    if response.startswith("HTTP/") and "TRACE /" in response:
        findings.append(create_finding(HTTP_TRACE_RULE, f"HTTP TRACE method is enabled on port {scan_result.port}"))

    return findings

def check_http_server_disclosure(target_ip, scan_result):
    """Check whether the HTTP server reveals detailed version information."""

    findings = []

    if scan_result.service != "HTTP":
        return findings

    response = probe_http(
        target_ip,
        scan_result.port
    )

    if not response:
        return findings

    server_header = None

    for line in response.splitlines()[1:]:
        if not line.strip():
            break

        if ":" in line:
            name, value = line.split(":", 1)

            if name.strip().lower() == "server":
                server_header = value.strip()
                break

    if server_header:
        findings.append(create_finding(HTTP_SERVER_DISCLOSURE_RULE, f"Server header on port {scan_result.port}:" f"{server_header}"))

    return findings

def run_security_checks(target_ip, scan_result):
    "Run all security checks against a scan result"
    findings = []
    findings.extend(check_telnet_security(scan_result))
    findings.extend(check_ftp_security(target_ip, scan_result))
    findings.extend(check_ssh_security(target_ip, scan_result))
    findings.extend(check_http_security(target_ip, scan_result))
    findings.extend(check_http_methods(target_ip, scan_result))
    findings.extend(check_http_server_disclosure(target_ip, scan_result))
    return findings

