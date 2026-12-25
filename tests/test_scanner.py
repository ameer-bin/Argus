from argus.scanner import (calculate_risk_score,
                           compare_versions,
                           version_matches,
                           parse_port_range,
                           check_vulnerabilities,
                           version_matches_product,
                           ScanResult)
from argus.security_checks import (check_telnet_security,
                                   check_ftp_security,
                                   check_ssh_security,
                                   check_http_security,
                                   run_security_checks,
                                   check_http_methods,
                                   check_http_server_disclosure)
from argus.rules import get_rule, create_finding
from unittest.mock import patch
from argus.database import VulnerabilityDatabase
from argus.nvd.importer import parse_cpe, parse_cve, import_nvd_page
from argus.nvd import importer


def test_calculate_rick_score():
    assert calculate_risk_score("Critical") == 4
    assert calculate_risk_score("High") == 3
    assert calculate_risk_score("Medium") == 2
    assert calculate_risk_score("Low") == 1
    assert calculate_risk_score("Unknown") == 0

def test_compare_versions():
    assert compare_versions("2.2.8", "2.2.19") < 0
    assert compare_versions("2.2.19", "2.2.19") == 0
    assert compare_versions("2.3.4", "2.2.19") > 0

def test_compare_versions_with_suffix():
    assert compare_versions("4.7p1", "4.7p2") < 0

def test_version_matches():
    assert version_matches("2.2.19", [">=2.2.0", "<=2.2.19"])
    assert not version_matches("2.2.20", [">=2.2.0", "<=2.2.19"])
    assert version_matches("2.3.4", ["2.3.4"])
    assert not version_matches("2.3.5", ["2.3.4"])
    assert version_matches("4.7p1", ["4.7p1"])
    assert not version_matches("4.7p2", ["4.7p1"])

def test_parse_port_range():
    assert parse_port_range("21") == [21]
    assert parse_port_range("21,22,23") == [21, 22, 23]
    assert parse_port_range("80-82") == [80, 81, 82]
    assert parse_port_range("21,80-82") == [21, 80, 81, 82]

def test_check_vulnerabilities():
    result = ScanResult(
        port=21,
        service="FTP",
        product="vsFTPd",
        version="2.3.4",
    )

    findings = check_vulnerabilities(result)
    findings_ids = [finding.id for finding in findings]

    assert "CVE-2011-2523" in findings_ids

def test_check_vulnerabilities_no_match():
    result = ScanResult(
        port=21,
        service="FTP",
        product="vsFTPd",
        version="2.3.5",
    )

    findings = check_vulnerabilities(result)

    assert findings == []

def test_telnet_security_check():
    result = ScanResult(
        port=23,
        service="Telnet"
    )

    findings = check_telnet_security(result)

    assert len(findings) == 1
    assert findings[0].id == "ARGUS-TELNET-001"
    assert findings[0].severity == "High"
    assert findings[0].match_type == "security_check"

def test_ssh_not_flagged_by_telnet_check():
    result = ScanResult(
        port=22,
        service="SSH",
        product="OpenSSH",
        version="4.7p1",
    )

    findings = check_telnet_security(result)

    assert findings == []

def test_anonymous_ftp_security_check():
    result = ScanResult(
        port=21,
        service="FTP",
        product="vsFTPd",
        version="2.3.4",
    )

    findings = check_ftp_security(
        "192.168.119.129",
        result,
    )

    assert len(findings) >= 1
    assert findings[0].id == "ARGUS-FTP-001"
    assert findings[0].severity == "Medium"
    assert findings[0].match_type == "security_check"

def test_ssh_security_check():
    result = ScanResult(
        port=22,
        service="SSH",
        product="OpenSSH",
        version="4.7p1",
    )

    findings = check_ssh_security(
        "192.168.119.129",
        result,
    )

    assert findings == []

def test_http_security_check():
    result = ScanResult(
        port=80,
        service="HTTP",
        product="Apache",
        version="2.2.8",
    )

    findings = check_http_security(
        "192.168.119.129",
        result,
    )

    assert len(findings) >= 1
    assert findings[0].id == "ARGUS-HTTP-001"
    assert findings[0].severity == "Low"
    assert findings[0].match_type == "security_check"

def test_http_methods_check():
    result = ScanResult(
        port=80,
        service="HTTP",
        product="Apache",
        version="2.2.8",
    )

    fake_response = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: message/http\r\n"
        "\r\n"
        "TRACE / HTTP/1.1\r\n"
        "HOST: 192.168.119.129\r\n"
    )

    with patch(
        "argus.security_checks.probe_http_method",
        return_value=fake_response
    ):
        findings = check_http_methods(
            "192.168.119.129",
            result,
        )

    finding_ids = [finding.id for finding in findings]

    assert "ARGUS-HTTP-002" in finding_ids
    assert findings[0].severity == "Medium"
    assert findings[0].match_type == "security_check"

def test_http_server_disclosure_check():
    result = ScanResult(
        port=80,
        service="HTTP",
        product="Apache",
        version="2.2.8",
    )

    fake_response = (
        "HTTP/1.1 200 OK\r\n"
        "Server: Apache/2.2.8 (Ubuntu) DAV/2\r\n"
        "Content-Type: text/html\r\n"
        "\r\n"
    )

    with patch(
        "argus.security_checks.probe_http",
        return_value=fake_response
    ):
        findings = check_http_server_disclosure(
            "192.168.119.129",
            result,
        )

    finding_ids = [finding.id for finding in findings]

    assert "ARGUS-HTTP-003" in finding_ids
    assert findings[0].severity == "Low"
    assert findings[0].match_type == "security_check"
 
def test_run_security_checks():
    result = ScanResult(port=22, service="Telnet")
    findings = run_security_checks("192.168.119.129", result)
    findings_ids = [finding.id for finding in findings]
    assert "ARGUS-TELNET-001" in findings_ids

def test_get_rule():
    rule = get_rule("ARGUS-TELNET-001")
    assert rule is not None
    assert rule.id == "ARGUS-TELNET-001"
    assert rule.title == "Telnet Service Exposed"

def test_get_unknown_rule():
    rule = get_rule("ARGUS-UNKNOWN-999")
    assert rule is None

def test_create_finding():
    rule = get_rule("ARGUS-TELNET-001")
    finding = create_finding(rule,"Telnet service detected on port 23")

    assert finding.id == "ARGUS-TELNET-001"
    assert finding.title == "Telnet Service Exposed"
    assert finding.severity == "High"
    assert finding.confidence == "High"
    assert finding.risk_score == 3
    assert finding.match_type == "security_check"
    assert finding.evidence == ("Telnet service detected on port 23")

def test_load_vulnerabilities():
    database = VulnerabilityDatabase("argus.db")
    database.initialize()
    vulnerabilities = database.load()

    assert isinstance(vulnerabilities, list)
    assert len(vulnerabilities) > 0
    assert "id" in vulnerabilities[0]
    assert "product" in vulnerabilities[0]
    assert "affected_versions" in vulnerabilities[0]


def test_parse_cpe_valid():
    result = parse_cpe(
        "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
    )

    assert result == {
        "vendor": "apache",
        "product": "http_server",
        "version": "2.4.58",
    }


def test_parse_cpe_invalid_format():
    assert parse_cpe("invalid:cpe") is None


def test_parse_cpe_non_application():
    result = parse_cpe(
        "cpe:2.3:o:microsoft:windows:10:*:*:*:*:*:*:*"
    )

    assert result is None


def test_parse_cpe_wildcard_version():
    result = parse_cpe(
        "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
    )

    assert result is not None
    assert result["version"] == "*"

def test_parse_cpe_special_characters():
    result = parse_cpe(
        r"cpe:2.3:a:vendor_name:product\_name:1.0:*:*:*:*:*:*:*"
    )

    assert result["product"] == "product_name"

def test_version_matches_product_exact():
    product = {
        "version": "2.3.4",
        "version_start": None,
        "start_including": None,
        "version_end": None,
        "end_including": None,
    }

    assert version_matches_product("2.3.4", product)
    assert not version_matches_product("2.3.5", product)


def test_version_matches_product_inclusive_range():
    product = {
        "version": "*",
        "version_start": "2.0",
        "start_including": 1,
        "version_end": "5.0",
        "end_including": 1,
    }

    assert version_matches_product("2.0", product)
    assert version_matches_product("3.0", product)
    assert version_matches_product("5.0", product)
    assert not version_matches_product("1.9", product)
    assert not version_matches_product("5.1", product)


def test_version_matches_product_exclusive_range():
    product = {
        "version": "*",
        "version_start": "2.0",
        "start_including": 0,
        "version_end": "5.0",
        "end_including": 0,
    }

    assert not version_matches_product("2.0", product)
    assert version_matches_product("2.1", product)
    assert not version_matches_product("5.0", product)


def test_parse_cve_version_range():
    cve = {
        "id": "CVE-2026-12345",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:apache:http_server:"
                                    "*:*:*:*:*:*:*:*"
                                ),
                                "versionStartIncluding": "2.0",
                                "versionEndExcluding": "5.0",
                            }
                        ]
                    }
                ]
            }
        ]
    }

    result = parse_cve(cve)

    assert len(result["affected_products"]) == 1

    product = result["affected_products"][0]

    assert product["vendor"] == "apache"
    assert product["product"] == "http_server"
    assert product["version"] == "*"
    assert product["version_start"] == "2.0"
    assert product["start_including"] == 1
    assert product["version_end"] == "5.0"
    assert product["end_including"] == 0



def test_import_nvd_page_version_range(tmp_path):
    database_path = str(tmp_path / "test_argus.db")

    data = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-12345",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Test vulnerability"
                        }
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                "cpe:2.3:a:apache:"
                                                "http_server:*:*:*:*:"
                                                "*:*:*:*"
                                            ),
                                            "versionStartIncluding": "2.0",
                                            "versionEndExcluding": "5.0"
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            }
        ]
    }

    imported = import_nvd_page(database_path, data)

    assert imported == 1

    database = VulnerabilityDatabase(database_path)
    vulnerabilities = database.load()

    assert len(vulnerabilities) == 1

    product = vulnerabilities[0]["affected_products"][0]

    assert product["vendor"] == "apache"
    assert product["product"] == "http_server"
    assert product["version_start"] == "2.0"
    assert product["start_including"] == 1
    assert product["version_end"] == "5.0"
    assert product["end_including"] == 0



def test_import_nvd_page_no_duplicates(tmp_path):
    database_path = str(tmp_path / "test_argus.db")

    cve = {
        "id": "CVE-2026-12346",
        "descriptions": [
            {
                "lang": "en",
                "value": "Duplicate test"
            }
        ],
        "references": [
            {"url": "https://example.com/reference"}
        ],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:apache:"
                                    "http_server:2.4.58:*:"
                                    "*:*:*:*:*:*"
                                )
                            }
                        ]
                    }
                ]
            }
        ]
    }

    data = {"vulnerabilities": [{"cve": cve}]}

    import_nvd_page(database_path, data)
    import_nvd_page(database_path, data)

    database = VulnerabilityDatabase(database_path)
    vulnerabilities = database.load()

    assert len(vulnerabilities) == 1
    assert len(vulnerabilities[0]["affected_products"]) == 1
    assert len(vulnerabilities[0]["references"]) == 1



def test_import_cve_no_duplicates(tmp_path, monkeypatch):
    database_path = str(tmp_path / "test_argus.db")

    cve = {
        "id": "CVE-2026-12347",
        "descriptions": [
            {
                "lang": "en",
                "value": "Single CVE import test"
            }
        ],
        "references": [
            {"url": "https://example.com/reference"}
        ],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:apache:"
                                    "http_server:2.4.58:*:"
                                    "*:*:*:*:*:*"
                                )
                            }
                        ]
                    }
                ]
            }
        ]
    }

    monkeypatch.setattr(
        importer,
        "fetch_cve",
        lambda cve_id: cve
    )

    importer.import_cve("CVE-2026-12347", database_path)
    importer.import_cve("CVE-2026-12347", database_path)

    database = VulnerabilityDatabase(database_path)
    vulnerabilities = database.load()

    assert len(vulnerabilities) == 1
    assert len(vulnerabilities[0]["affected_products"]) == 1
    assert len(vulnerabilities[0]["references"]) == 1
