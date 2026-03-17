"""
core/verifier.py – Code safety validation utilities.

Validates Python code via ast.parse() without executing it.
Provides output sanitization for LLM-generated code.
"""

import ast
import re


def is_valid_python(code: str) -> bool:
    """Check whether *code* is syntactically valid Python.

    Returns True if ast.parse succeeds, False otherwise.
    The code is **never** executed.
    """
    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False


def strip_markdown_fences(text: str) -> str:
    """Remove common markdown code fences from LLM output.

    Handles ```python ... ```, ``` ... ```, and leading/trailing whitespace.
    """
    # Remove ```python or ```py or ``` fences
    text = re.sub(r"^```(?:python|py)?\s*\n?", "", text, flags=re.MULTILINE)
    text = re.sub(r"\n?```\s*$", "", text, flags=re.MULTILINE)
    return text.strip()


def extract_code_block(raw: str) -> str:
    """Extract the first fenced code block from *raw*, or return the
    whole string stripped of fences if no block is found."""
    # Try to find a fenced block first
    match = re.search(
        r"```(?:python|py)?\s*\n(.*?)```", raw, re.DOTALL
    )
    if match:
        return match.group(1).strip()
    return strip_markdown_fences(raw)


def sanitize_output(raw: str) -> str:
    """Full pipeline: extract code from LLM output, strip fences,
    and return cleaned source.  Does **not** validate syntax – call
    is_valid_python() separately.
    """
    code = extract_code_block(raw)
    # Remove any remaining non-code preamble lines (e.g. "Here is the code:")
    lines = code.splitlines()
    code_lines = []
    started = False
    for line in lines:
        if not started:
            # Skip leading comment-like or explanation lines
            stripped = line.strip()
            if (
                stripped == ""
                or stripped.startswith("#")
                or stripped.startswith("import")
                or stripped.startswith("from")
                or stripped.startswith("def ")
                or stripped.startswith("class ")
                or stripped.startswith("@")
                or stripped.startswith("\"\"\"")
                or stripped.startswith("'''")
            ):
                started = True
                code_lines.append(line)
            # else skip preamble line
        else:
            code_lines.append(line)
    return "\n".join(code_lines) if code_lines else code
