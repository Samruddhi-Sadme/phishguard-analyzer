import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, render_template, request
from analyzer import analyze_url

app = Flask(__name__)
DB_PATH = Path(__file__).resolve().parent / "scans.db"


def init_db() -> None:
    """Create the scan history table if it doesn't exist yet."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan(result: dict) -> None:
    """Persist a scan result to SQLite."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scan_history (url, score, risk_level, reasons_json, scanned_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result["url"],
                result["score"],
                result["risk_level"],
                json.dumps(result["reasons"]),
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            ),
        )
        conn.commit()


def get_recent_scans(limit: int = 10) -> list[dict]:
    """Fetch recent scans for the history table."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, url, score, risk_level, reasons_json, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    scans = []
    for row in rows:
        scans.append(
            {
                "id": row["id"],
                "url": row["url"],
                "score": row["score"],
                "risk_level": row["risk_level"],
                "reasons": json.loads(row["reasons_json"]),
                "scanned_at": row["scanned_at"],
            }
        )
    return scans


init_db()


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        submitted_url = request.form.get("url", "")
        result = analyze_url(submitted_url)
        if result["risk_level"] != "Invalid":
            save_scan(result)

    history = get_recent_scans()
    return render_template("index.html", result=result, history=history)


if __name__ == "__main__":
    app.run(debug=True)