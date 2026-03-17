# Vulnerable: Unsafe YAML loading
import yaml

def load_config(config_path):
    """Load YAML config - VULNERABLE, uses unsafe yaml.load."""
    with open(config_path, "r") as f:
        return yaml.load(f, Loader=yaml.Loader)

def parse_yaml_string(yaml_str):
    """Parse YAML from string - VULNERABLE to arbitrary code execution."""
    return yaml.load(yaml_str)

def load_user_yaml(user_input):
    """Load user-supplied YAML - VULNERABLE."""
    data = yaml.load(user_input, Loader=yaml.UnsafeLoader)
    return data

if __name__ == "__main__":
    print(load_config("config.yaml"))
