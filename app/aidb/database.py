import sqlite3

DB_NAME = "vulnerability.db"

def create_table():
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS current_findings (
                finding_id INTEGER PRIMARY KEY AUTOINCREMENT, /* CAN IDENTIFY DIFFERENT OS FOR SAME CVEs */
                vendor TEXT,
                package TEXT, /* PRODUCT */
                installed_version TEXT,
                cve_id TEXT,
                cwe_id TEXT,
                severity TEXT,
                affected_asset TEXT /* AFTER AI GENERATE */
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS risk_assessments (
                risk_id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL UNIQUE,
                score REAL,
                level TEXT,
                priority TEXT,
                FOREIGN KEY (finding_id)
                    REFERENCES current_findings(finding_id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS remediation_knowledge (
                rem_id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL UNIQUE,
                description TEXT,
                cvss_score REAL,
                remediation TEXT,
                mitigation TEXT,
                url TEXT,
                rem_status TEXT DEFAULT "Unavailable",
                last_update TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS remediation_plans (
                plan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                rem_id INTEGER,
                recommended_action TEXT,
                mitigation TEXT,
                business_impact TEXT,
                implementation_steps TEXT,
                plan_status TEXT DEFAULT 'Pending',
                generated_date TEXT,

                FOREIGN KEY (finding_id)
                    REFERENCES current_findings(finding_id)
                    ON DELETE CASCADE,

                FOREIGN KEY (rem_id)
                    REFERENCES remediation_knowledge(rem_id)
                    ON DELETE SET NULL
            )
        """)

#INSERT JSON RESULTS FROM 2
def insert(findings):
    with sqlite3.connect(DB_NAME) as conn:
        create_table()
        conn.executemany("""
            INSERT INTO current_findings
            (package, installed_version, cve_id, cwe_id, severity)
            VALUES (:package, :installed_version, :cve_id, :cwe_id, :severity)
        """, findings)

    print("Scanner findings inserted successfully.")
