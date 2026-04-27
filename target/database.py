import sqlite3
import os

DB_PATH = os.environ.get("DB_PATH", "/app/data/corpvault.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    schema_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")
    with open(schema_path) as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
