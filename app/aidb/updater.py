import os
import sqlite3
import nvdlib
from datetime import datetime, timezone
from database import DB_NAME, create_table

API_KEY = os.getenv("API_KEY")

# GET CVE IDs FROM SCANNER FINDINGS
def get_info():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT DISTINCT cve_id
            FROM current_findings
            WHERE cve_id IS NOT NULL
        """)
        return cursor.fetchall()

# INSERT/UPDATE CVEs
def save_cve(data):
    with sqlite3.connect(DB_NAME) as conn:

        existing = conn.execute(
            """
            SELECT rem_id
            FROM remediation_knowledge
            WHERE cve_id = ?
            """,
            (data["cve_id"],)
        ).fetchone()

        conn.execute("""
            INSERT INTO remediation_knowledge (
                cve_id, description, cvss_score,
                url, rem_status, last_update
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(cve_id) DO UPDATE SET
                description = excluded.description,
                cvss_score = excluded.cvss_score,
                url = excluded.url,
                last_update = excluded.last_update
        """, (
            data["cve_id"],
            data["description"],
            data["cvss_score"],
            data["url"],
            data["rem_status"],
            datetime.now(timezone.utc).isoformat()
        ))

        return "Updated" if existing else "Inserted"

def main():
    create_table()

    cves = get_info()

    for (cve_id,) in cves:

        results = nvdlib.searchCVE(
            cveId=cve_id,
            key=API_KEY
        )

        if not results:
            print(f"No results for {cve_id} in NVD.")
            continue

        for cve in results:

            description = next(
                (
                    item.value
                    for item in cve.descriptions
                    if item.lang == "en"
                ),
                None
            )

            score = cve.score
            cvss_score = score[1] if score else None

            data = {
                "cve_id": cve.id,
                "description": description,
                "cvss_score": cvss_score,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve.id}",
                "rem_status": "Unavailable"
            }

            status = save_cve(data)
            print(f"{cve_id}: {status}")
            break

if __name__ == "__main__":
    main()