# Vulnerable: SQL Injection via string formatting
import sqlite3

def get_user(username):
    """Fetch user by username - VULNERABLE to SQL injection."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)
    result = cursor.fetchone()
    conn.close()
    return result

if __name__ == "__main__":
    print(get_user("admin"))
