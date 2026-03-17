# Vulnerable: Hardcoded secrets and credentials
import requests

API_KEY = "sk-proj-abc123def456ghi789"
DATABASE_PASSWORD = "super_secret_password_123"
AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

def connect_to_api():
    """Connect to API with hardcoded key - VULNERABLE."""
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get("https://api.example.com/data", headers=headers)

def get_db_connection():
    """Connect to database with hardcoded password - VULNERABLE."""
    import sqlite3
    conn = sqlite3.connect("app.db")
    conn.execute(f"PRAGMA key = '{DATABASE_PASSWORD}'")
    return conn

if __name__ == "__main__":
    print("API Key:", API_KEY)
