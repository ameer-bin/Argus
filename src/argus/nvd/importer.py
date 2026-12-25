import json
import urllib.request
import urllib.error
from pathlib import Path
from src.argus.database import VulnerabilityDatabase

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cve(cve_id):
    """Fetch a single CVE from the NVD API."""

    url = f"{NVD_API_URL}?cveId={cve_id}"

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Argus-Vulnerability-Scanner/1.0"
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.load(response)

    except urllib.error.HTTPError as error:
        print(f"[!] NVD API HTTP error: {error.code}")
        return None

    except urllib.error.URLError as error:
        print(f"[!] NVD API connection error: {error.reason}")
        return None

    except TimeoutError:
        print("[!] NVD API request timed out.")
        return None

    if data.get("totalResults", 0) == 0:
        print(f"[!] CVE not found: {cve_id}")
        return None

    return data["vulnerabilities"][0]["cve"]

def fetch_cves(
    start_index=0,
    results_per_page=10,
    last_mod_start_date=None,
    last_mod_end_date=None,
):
    """Fetch a page of CVEs from the NVD API."""

    params = [
        f"startIndex={start_index}",
        f"resultsPerPage={results_per_page}",
    ]

    if last_mod_start_date:
        params.append(
            f"lastModStartDate={last_mod_start_date}"
        )

    if last_mod_end_date:
        params.append(
            f"lastModEndDate={last_mod_end_date}"
        )

    url = f"{NVD_API_URL}?{'&'.join(params)}"

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Argus-Vulnerability-Scanner/1.0"
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.load(response)

    except urllib.error.HTTPError as error:
        print(f"[!] NVD API HTTP error: {error.code}")
        return None

    except urllib.error.URLError as error:
        print(f"[!] NVD API connection error: {error.reason}")
        return None

    except TimeoutError:
        print("[!] NVD API request timed out.")
        return None

    return data

def import_nvd_page(
    database_path,
    start_index=0,
    results_per_page=10,
    last_mod_start_date=None,
    last_mod_end_date=None,
):
    """Fetch and import one page of CVEs into the Argus database."""

    data = fetch_cves(
        start_index=start_index,
        results_per_page=results_per_page,
        last_mod_start_date=last_mod_start_date,
        last_mod_end_date=last_mod_end_date,
    )

    if data is None:
        return 0

    database = VulnerabilityDatabase(database_path)

    database.initialize()
    database.migrate_to_nvd_fields()

    imported = 0

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve")

        if not cve:
            continue

        parsed = parse_cve(cve)

        with database.connect() as connection:
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT OR REPLACE INTO vulnerabilities
                (
                    id,
                    title,
                    product,
                    severity,
                    confidence,
                    description,
                    cvss_score,
                    published_date,
                    last_modified
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    parsed["id"],
                    parsed["id"],
                    parsed["product"],
                    parsed["severity"],
                    "High",
                    parsed["description"],
                    parsed["cvss_score"],
                    parsed["published_date"],
                    parsed["last_modified"],
                ),
            )

            for version in parsed["affected_versions"]:
                cursor.execute(
                    """
                    SELECT 1
                    FROM affected_versions
                    WHERE vulnerability_id = ?
                    AND version = ?
                    AND operator = ?
                    """,
                    (parsed["id"], version, "="),
                )

                if cursor.fetchone() is None:
                    cursor.execute(
                        """
                        INSERT INTO affected_versions
                        (
                            vulnerability_id,
                            version,
                            operator
                        )
                        VALUES (?, ?, ?)
                        """,
                        (parsed["id"], version, "="),
                    )

            for reference in parsed["references"]:
                cursor.execute(
                    """
                    SELECT 1
                    FROM cve_references
                    WHERE vulnerability_id = ?
                    AND url = ?
                    """,
                    (parsed["id"], reference),
                )

                if cursor.fetchone() is None:
                    cursor.execute(
                        """
                        INSERT INTO cve_references
                        (
                            vulnerability_id,
                            url
                        )
                        VALUES (?, ?)
                        """,
                        (parsed["id"], reference),
                    )

        imported += 1

    return imported

def nvd_update(database_path, days=7):
    """Update the Argus database with recently modified CVEs."""

    from datetime import datetime, timedelta, timezone

    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=days)

    start_date = start_date.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_date = end_date.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    start_index = 0
    results_per_page = 100
    total_imported = 0

    print("[*] Checking NVD for updated CVEs...")

    while True:
        data = fetch_cves(
            start_index=start_index,
            results_per_page=results_per_page,
            last_mod_start_date=start_date,
            last_mod_end_date=end_date,
        )

        if data is None:
            return total_imported

        vulnerabilities = data.get("vulnerabilities", [])
        total_results = data.get("totalResults", 0)

        if not vulnerabilities:
            break

        imported = import_nvd_page(
            database_path,
            start_index=start_index,
            results_per_page=results_per_page,
            last_mod_start_date=start_date,
            last_mod_end_date=end_date,
        )

        total_imported += imported

        print(
            f"[*] Progress: "
            f"{min(start_index + results_per_page, total_results)}"
            f"/{total_results}"
        )

        start_index += results_per_page

        if start_index >= total_results:
            break

    print(f"[+] NVD update complete. Imported: {total_imported}")

    return total_imported

def parse_cpe(cpe):
    """Extract product and version from a CPE 2.3 string."""

    parts = cpe.split(":")

    if len(parts) < 6:
        return None

    part = parts[2]
    vendor = parts[3]
    product = parts[4]
    version = parts[5]

    if part != "a":
        return None

    if version in ("*", "-", ""):
        return None

    return {
        "vendor": vendor,
        "product": product,
        "version": version,
    }

def parse_cve(cve):
    """Extract useful information from an NVD CVE object."""

    cve_id = cve.get("id")

    descriptions = cve.get("descriptions", [])

    description = ""

    for item in descriptions:
        if item.get("lang") == "en":
            description = item.get("value", "")
            break

    published_date = cve.get("published")
    last_modified = cve.get("lastModified")

    references = []

    for reference in cve.get("references", []):
        url = reference.get("url")

        if url:
            references.append(url)

    references = sorted(set(references))

    affected_versions = []
    products = []

    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue

                cpe = match.get("criteria")

                if not cpe:
                    continue

                parsed_cpe = parse_cpe(cpe)

                if not parsed_cpe:
                    continue

                product = parsed_cpe["product"]
                version = parsed_cpe["version"]

                if product not in products:
                    products.append(product)

                if version not in affected_versions:
                    affected_versions.append(version)

    cvss_score = None
    severity = "UNKNOWN"

    metrics = cve.get("metrics", {})

    for metric_name in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):
        metric_list = metrics.get(metric_name, [])

        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})

            cvss_score = cvss_data.get("baseScore")

            severity = (
                cvss_data.get("baseSeverity")
                or metric_list[0].get("baseSeverity")
                or "UNKNOWN"
            )

            break

    return {
        "id": cve_id,
        "product": products[0] if products else "Unknown",
        "affected_versions": affected_versions,
        "description": description,
        "cvss_score": cvss_score,
        "severity": severity,
        "published_date": published_date,
        "last_modified": last_modified,
        "references": references,
    }


def test_cve(cve_id):
    """Fetch and display a CVE without storing it."""

    print(f"[*] Fetching {cve_id} from NVD...")

    cve = fetch_cve(cve_id)

    if cve is None:
        return

    parsed = parse_cve(cve)

    print("\n[+] CVE information")
    print("----------------------------")
    print(f"ID:             {parsed['id']}")
    print(f"Severity:       {parsed['severity']}")
    print(f"CVSS Score:     {parsed['cvss_score']}")
    print(f"Published:      {parsed['published_date']}")
    print(f"Last Modified:  {parsed['last_modified']}")

    print("\nDescription:")
    print(parsed["description"])

    print("\nReferences:")

    for reference in parsed["references"]:
        print(f"  - {reference}")


def import_cve(cve_id, database_path):
    """Fetch a CVE from NVD and store it in the Argus database."""

    print(f"[*] Fetching {cve_id} from NVD...")

    cve = fetch_cve(cve_id)

    if cve is None:
        return False

    parsed = parse_cve(cve)

    database = VulnerabilityDatabase(database_path)

    database.initialize()
    database.migrate_to_nvd_fields()

    with database.connect() as connection:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT OR REPLACE INTO vulnerabilities
            (
                id,
                title,
                product,
                severity,
                confidence,
                description,
                cvss_score,
                published_date,
                last_modified
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parsed["id"],
                parsed["id"],
                parsed["product"],
                parsed["severity"],
                "High",
                parsed["description"],
                parsed["cvss_score"],
                parsed["published_date"],
                parsed["last_modified"],
            ),
        )

        for affected_version in parsed["affected_versions"]:
            cursor.execute(
                """
                SELECT 1
                FROM affected_versions
                WHERE vulnerability_id = ?
                AND version = ?
                AND operator = ?
                """,
                (
                    parsed["id"],
                    affected_version,
                    "=",
                ),
            )

            if cursor.fetchone() is None:
                cursor.execute(
                    """
                    INSERT INTO affected_versions
                    (
                        vulnerability_id,
                        version,
                        operator
                    )
                    VALUES (?, ?, ?)
                    """,
                    (
                        parsed["id"],
                        affected_version,
                        "=",
                    ),
                )

        for reference in parsed["references"]:
            cursor.execute(
                """
                SELECT 1
                FROM cve_references
                WHERE vulnerability_id = ?
                AND url = ?
                """,
                (
                    parsed["id"],
                    reference,
                ),
            )

            if cursor.fetchone() is None:
                cursor.execute(
                    """
                    INSERT INTO cve_references
                    (
                        vulnerability_id,
                        url
                    )
                    VALUES (?, ?)
                    """,
                    (
                        parsed["id"],
                        reference,
                    ),
                )

    print(f"[+] Imported {cve_id} successfully.")

    return True


