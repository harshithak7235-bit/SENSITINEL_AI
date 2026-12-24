import sqlite3

DB_NAME = "security_history.db"


def create_database():

    connection = sqlite3.connect(DB_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            prompt TEXT,
            status TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            category TEXT,
            explanation TEXT,
            sensitive_data TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(record):

    connection = sqlite3.connect(DB_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history (
            scan_time,
            prompt,
            status,
            risk_score,
            risk_level,
            category,
            explanation,
            sensitive_data
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record["time"],
        record["prompt"],
        record["status"],
        record["risk_score"],
        record["risk_level"],
        record["category"],
        record["explanation"],
        record["sensitive_data"]
    ))

    connection.commit()
    connection.close()


def get_all_scans():

    connection = sqlite3.connect(DB_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()

    connection.close()

    return records


def clear_scans():

    connection = sqlite3.connect(DB_NAME)

    cursor = connection.cursor()

    cursor.execute("DELETE FROM scan_history")

    connection.commit()
    connection.close()