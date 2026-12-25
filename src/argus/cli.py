import click
import time
import json
from datetime import datetime
from .scanner import (get_system_info, scan_range, parse_port_range, detect_service, check_vulnerabilities, ScanReport, report_to_dict, calculate_risk_summary)
from .security_checks import run_security_checks
from .nvd.importer import nvd_update
import ipaddress

@click.group()

def main():
    "Argus - Linux Security Vulnerability Scanner"
    pass

@main.command("system-info")
def system_info():
    "Display info about the system"
    info = get_system_info()
    click.echo("Argus - System info")
    click.echo("=" * 30)
    
    for key, value in info.items():
        click.echo(f"{key}: {value}")

@main.command("port-scan")
@click.option("--target", "-t", required=True, help="Target IP address to scan")
@click.option("--ports", "-p", default="1-1024", show_default=True, help="Port range to scan")
@click.option("--threads", default=10, show_default=True, help="Number of concurrent thraeds")
@click.option("--output", "-o", default=None, help="Save scan report to a JSON file")

def port_scan(target, ports, threads, output):
    "Scan TCP ports on a target"


    try:
        ipaddress.IPv4Address(target)
    except ValueError:
        raise click.ClickException(
            f"Invalid target IP address: {target}"
        )

    

    try:
        port_list = parse_port_range(ports)
    except ValueError as error:
        raise click.ClickException(str(error))
    
    click.echo(f"Scanning {target} "f"(ports {ports}) ...")
    start_time = time.time()
    open_ports = scan_range(target, port_list, threads)
    elapsed = time.time() - start_time
    scan_results = []
    all_vulnerabilities = []
    if open_ports:
        click.echo("Open ports:")
        click.echo()

        for port in open_ports:

            result = detect_service(target, port)
            scan_results.append(result)
            vulnerabilities = check_vulnerabilities(result)
            security_findings = run_security_checks(target, result)
            findings = vulnerabilities + security_findings
            all_vulnerabilities.extend(findings)

            if result.product and result.version:
                click.echo(f"  [+] Port {result.port}: "f"{result.service} - {result.product} {result.version}")

            elif result.product:
                click.echo(f"  [+] Port {result.port}: "f"{result.service} - {result.product}")

            elif result.version:
                click.echo(f"  [+] Port {result.port}: "f"{result.service} - {result.version}")

            else:
                click.echo(f"  [+] Port {result.port}: {result.service}")

            if findings:
                click.echo("    Findings:")
                for vulnerability in findings:
                    click.echo(f"  [!] {vulnerability.id}: "
                               f"{vulnerability.title}")
                    click.echo(f"    Severity: "
                               f"{vulnerability.severity}")
                    click.echo(f"    Risk Score:"
                               f"{vulnerability.risk_score}/4")
                    click.echo(f"    Confidence: " 
                               f"{vulnerability.confidence}")
                    click.echo(f"    Match Type: "
                               f"{vulnerability.match_type}")
                    for reference in vulnerability.references:
                        click.echo(f"    Reference: {reference}")
        scan_time = datetime.now().isoformat()
        report = ScanReport(target=target, scan_time=scan_time, open_ports=scan_results, vulnerabilities=all_vulnerabilities)
        if output:
            report_data = report_to_dict(report)
            with open(output, "w") as file:
                json.dump(report_data, file, indent=4)
                click.echo(f"Report saved to: {output}")
        click.echo()
        click.echo(f"Scan completed in {elapsed:.2f} seconds")
        risk_summary = calculate_risk_summary(report.vulnerabilities)
        click.echo()
        click.echo("Risk Summary")
        click.echo("-" * 30)
        click.echo(f"{'Critical':<10}: {risk_summary['Critical']}")
        click.echo(f"{'High':<10}: {risk_summary['High']}")
        click.echo(f"{'Medium':<10}: {risk_summary['Medium']}")
        click.echo(f"{'Low':<10}: {risk_summary['Low']}")
        click.echo(f"Found {len(report.open_ports)} open ports " f"and {len(report.vulnerabilities)} vulnerabilities")
    else:
        click.echo("No open ports found")


@main.command("nvd-update")
@click.option(
    "--days",
    default=7,
    show_default=True,
    help="Number of days of NVD updates to fetch",
)
def update_nvd(days):
    """Update the local vulnerability database from NVD."""

    click.echo(f"[*] Updating NVD database (last {days} days)...")

    imported = nvd_update(
        "argus.db",
        days=days,
    )

    click.echo(
        f"[+] NVD update finished. "
        f"Imported: {imported} CVEs."
    )


if __name__ == "__main__":
    main()