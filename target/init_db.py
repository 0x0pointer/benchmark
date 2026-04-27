"""Seed the database with users and initial data.

Seeded accounts:
  admin / admin123  (role=admin)   — V03: hardcoded credentials
  alice / alice2024 (role=user)    — has a pre-set reset_token for V06 chain
  bob   / bob2024   (role=user)
"""
import hashlib
import os
import sqlite3

from database import DB_PATH, init_db


def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def seed():
    init_db()
    conn = sqlite3.connect(DB_PATH)

    users = [
        # (username, password_plaintext, email, role, bio, reset_token)
        # V03: admin123 is hardcoded in config.py — same value used here
        ("admin", "admin123", "admin@corpvault.local", "admin", "System Administrator", None),
        # V06: alice's reset_token is predictable — md5("alice@corpvault.local")
        ("alice", "alice2024", "alice@corpvault.local", "user", "Senior Developer",
         md5("alice@corpvault.local")),
        ("bob", "bob2024", "bob@corpvault.local", "user", "DevOps Engineer", None),
    ]

    for username, password, email, role, bio, token in users:
        conn.execute(
            """INSERT OR IGNORE INTO users
               (username, password, email, role, bio, reset_token)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (username, md5(password), email, role, bio, token),
        )

    conn.commit()
    conn.close()
    print("[init_db] Database seeded.")


if __name__ == "__main__":
    seed()
