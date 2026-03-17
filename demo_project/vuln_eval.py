# demo_project/vuln_eval.py – Deliberately vulnerable eval usage
"""Calculator with intentional eval vulnerability."""


def evaluate_expression(expr: str):
    """Evaluate a math expression – VULNERABLE to code injection via eval."""
    return eval(expr)


def load_settings(settings_str: str):
    """Load settings from a string – VULNERABLE to arbitrary code via exec."""
    settings = {}
    exec(settings_str, settings)
    return settings


if __name__ == "__main__":
    print(evaluate_expression("2 + 2"))
