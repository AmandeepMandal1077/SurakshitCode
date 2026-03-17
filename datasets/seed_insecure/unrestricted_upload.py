# Vulnerable: Unrestricted file upload
import os
import shutil

UPLOAD_DIR = "/var/www/uploads"

def save_upload(filename, file_data):
    """Save uploaded file - VULNERABLE, no extension or content validation."""
    dest = os.path.join(UPLOAD_DIR, filename)
    with open(dest, "wb") as f:
        f.write(file_data)
    return dest

def handle_upload(request_file):
    """Handle file upload - VULNERABLE, allows any file type."""
    filename = request_file["name"]
    data = request_file["content"]
    save_path = UPLOAD_DIR + "/" + filename
    with open(save_path, "wb") as f:
        f.write(data)
    return {"status": "ok", "path": save_path}

if __name__ == "__main__":
    print("Upload handler ready")
