import sqlite3
from pathlib import Path
import json


class VulnerabilityDatabase:
    """Manage the Argus vulnerability database."""

    def __init__(self, file):
        self.file = Path(file)

    def connect(self):
        """Open a connection to the SQLite database."""

        return sqlite3.connect(self.file)

    def initialize(self):
        """Create the vulnerability database tables."""

        with self.connect() as connection:
            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    product TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT,
                    description TEXT
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS affected_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    UNIQUE(vulnerability_id, version, operator),
                    FOREIGN KEY (vulnerability_id)
                        REFERENCES vulnerabilities(id)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS affected_products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    version TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    FOREIGN KEY (vulnerability_id)
                        REFERENCES vulnerabilities(id)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cve_references (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    UNIQUE(vulnerability_id, url),
                    FOREIGN KEY (vulnerability_id)
                    REFERENCES vulnerabilities(id)
                )
            """)
        self.migrate_to_nvd_fields()

    
    
    def migrate_to_nvd_fields(self):
        """Add NVD-related fields to the vulnerability database."""

        with self.connect() as connection:
            cursor = connection.cursor()

            cursor.execute("PRAGMA table_info(vulnerabilities)")
            existing_columns = {
                row[1] for row in cursor.fetchall()
            }

            new_vulnerability_columns = {
                "cvss_score": "REAL",
                "published_date": "TEXT",
                "last_modified": "TEXT",
            }

            for column, column_type in new_vulnerability_columns.items():
                if column not in existing_columns:
                    cursor.execute(
                        f"ALTER TABLE vulnerabilities "
                        f"ADD COLUMN {column} {column_type}"
                    )

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS affected_products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    version TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    FOREIGN KEY (vulnerability_id)
                        REFERENCES vulnerabilities(id)
                )
            """)

            cursor.execute("PRAGMA table_info(affected_products)")
            existing_columns = {
                row[1] for row in cursor.fetchall()
            }

            new_product_columns = {
                "version_start": "TEXT",
                "start_including": "INTEGER",
                "version_end": "TEXT",
                "end_including": "INTEGER",
            }

            for column, column_type in new_product_columns.items():
                if column not in existing_columns:
                    cursor.execute(
                        f"ALTER TABLE affected_products "
                        f"ADD COLUMN {column} {column_type}"
                    )



    def import_json(self, json_file):
        """Import vulnerability data from a JSON file."""

        json_file = Path(json_file)

        with json_file.open("r", encoding="utf-8") as f:
            vulnerabilities = json.load(f)

        with self.connect() as connection:
            cursor = connection.cursor()

            for vulnerability in vulnerabilities:
                cursor.execute(
                    """
                    INSERT OR IGNORE INTO vulnerabilities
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
                        vulnerability["id"],
                        vulnerability["title"],
                        vulnerability["product"],
                        vulnerability["severity"],
                        vulnerability.get("confidence"),
                        vulnerability["description"],
                        vulnerability.get("cvss_score"),
                        vulnerability.get("published_date"),
                        vulnerability.get("last_modified"),
                    ),
                )

                for affected_version in vulnerability["affected_versions"]:
                    if affected_version.startswith(">="):
                        operator = ">="
                        version = affected_version[2:]

                    elif affected_version.startswith("<="):
                        operator = "<="
                        version = affected_version[2:]

                    elif affected_version.startswith(">"):
                        operator = ">"
                        version = affected_version[1:]

                    elif affected_version.startswith("<"):
                        operator = "<"
                        version = affected_version[1:]

                    else:
                        operator = "="
                        version = affected_version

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
                            vulnerability["id"],
                            version,
                            operator,
                        ),
                    )

                for reference in vulnerability["references"]:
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
                            vulnerability["id"],
                            reference,
                        ),
                    )

    def load(self):
        """Load vulnerabilities from the SQLite database."""

        vulnerabilities = []

        with self.connect() as connection:
            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS affected_products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vulnerability_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    version TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    FOREIGN KEY (vulnerability_id)
                        REFERENCES vulnerabilities(id)
                )
            """)

            cursor.execute("""
                SELECT
                    id,
                    title,
                    product,
                    severity,
                    confidence,
                    description,
                    cvss_score,
                    published_date,
                    last_modified
                FROM vulnerabilities
            """)

            rows = cursor.fetchall()

            for row in rows:
                (
                    vulnerability_id,
                    title,
                    product,
                    severity,
                    confidence,
                    description,
                    cvss_score,
                    published_date,
                    last_modified
                ) = row

                cursor.execute("""
                    SELECT operator, version
                    FROM affected_versions
                    WHERE vulnerability_id = ?
                """, (vulnerability_id,))

                affected_versions = []

                for operator, version in cursor.fetchall():
                    if operator == "=":
                        affected_versions.append(version)
                    else:
                        affected_versions.append(
                            f"{operator}{version}"
                        )
                cursor.execute("""
                        SELECT
                            vendor,
                            product,
                            version,
                            operator,
                            version_start,
                            start_including,
                            version_end,
                            end_including
                        FROM affected_products
                        WHERE vulnerability_id = ?
                    """, (vulnerability_id,))

                affected_products = [
                    {
                        "vendor": row[0],
                        "product": row[1],
                        "version": row[2],
                        "operator": row[3],
                        "version_start": row[4],
                        "start_including": row[5],
                        "version_end": row[6],
                        "end_including": row[7],
                    }
                    for row in cursor.fetchall()
                ]
                cursor.execute("""
                    SELECT url
                    FROM cve_references
                    WHERE vulnerability_id = ?
                """, (vulnerability_id,))

                references = [
                    row[0]
                    for row in cursor.fetchall()
                ]

                vulnerabilities.append({
                    "id": vulnerability_id,
                    "title": title,
                    "product": product,
                    "affected_versions": affected_versions,
                    "affected_products": affected_products,
                    "severity": severity,
                    "confidence": confidence,
                    "description": description,
                    "cvss_score": cvss_score,
                    "published_date": published_date,
                    "last_modified": last_modified,
                    "references": references,
                })

        return vulnerabilities