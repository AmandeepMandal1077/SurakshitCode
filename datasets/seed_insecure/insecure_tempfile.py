# Vulnerable: Insecure temporary file creation
import tempfile
import os

def save_temp_data(data):
    """Save data to a temp file - VULNERABLE, predictable filename."""
    tmp_path = "/tmp/app_data_" + str(os.getpid()) + ".txt"
    with open(tmp_path, "w") as f:
        f.write(data)
    return tmp_path

def create_temp_config(config):
    """Create temp config - VULNERABLE, world-readable."""
    fd = open(tempfile.mktemp(), "w")  # noqa: S306 - intentionally insecure
    fd.write(config)
    fd.close()
    return fd.name

if __name__ == "__main__":
    print(save_temp_data("secret data"))
