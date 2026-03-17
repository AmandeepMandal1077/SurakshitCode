# Vulnerable: eval / exec abuse
def calculate(expression):
    """Evaluate a mathematical expression - VULNERABLE to code execution."""
    return eval(expression)

def run_dynamic_code(code_string):
    """Execute dynamic code - VULNERABLE to arbitrary code execution."""
    exec(code_string)

def process_config(config_str):
    """Process a config string - VULNERABLE to eval injection."""
    config = eval(config_str)
    return config

if __name__ == "__main__":
    print(calculate("2 + 2"))
