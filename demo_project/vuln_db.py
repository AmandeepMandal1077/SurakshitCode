# demo_project/vuln_db.py – Deliberately vulnerable database helper
"""Database helper with intentional SQL injection vulnerability."""

import sqlite3
import os


def get_user_by_name(db_path: str, username: str):
    """Fetch user by name – VULNERABLE to SQL injection."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    # BAD: string formatting instead of parameterized query
    query = "SELECT * FROM users WHERE name = '%s'" % username
    cursor.execute(query)
    result = cursor.fetchall()
    conn.close()
    return result


def delete_user(db_path: str, user_id: str):
    """Delete a user – VULNERABLE to SQL injection."""
    conn = sqlite3.connect(db_path)
    conn.execute("DELETE FROM users WHERE id = " + user_id)
    conn.commit()
    conn.close()


def run_admin_command(cmd: str):
    """Run an admin command – VULNERABLE to command injection."""
    os.system("echo Admin: " + cmd)


if __name__ == "__main__":
    print("This is a demo vulnerable file.")
