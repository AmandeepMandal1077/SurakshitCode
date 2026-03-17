# demo_project/safe_file_io.py – Safe file I/O
"""File I/O utilities using safe practices."""

import os


def read_config(config_path: str) -> dict:
    """Read a simple key=value config file safely."""
    config = {}
    abs_path = os.path.abspath(config_path)
    if not os.path.isfile(abs_path):
        return config
    with open(abs_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip()
    return config


def write_log(log_dir: str, message: str) -> None:
    """Append a log message to a file safely."""
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "app.log")
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(message + "\n")


if __name__ == "__main__":
    write_log("logs", "Application started")
    print("Log written.")
