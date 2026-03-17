# Vulnerable: Path traversal
import os

def read_file(base_dir, filename):
    """Read a file from a directory - VULNERABLE to path traversal."""
    filepath = os.path.join(base_dir, filename)
    with open(filepath, "r") as f:
        return f.read()

def serve_file(user_path):
    """Serve a file based on user input - VULNERABLE to directory traversal."""
    full_path = "/var/www/uploads/" + user_path
    with open(full_path, "rb") as f:
        return f.read()

def download_file(base, name):
    """Download handler - VULNERABLE, no path validation."""
    path = base + "/" + name
    return open(path, "rb").read()

if __name__ == "__main__":
    print(read_file(".", "test.txt"))
