"""
core/llm_client.py – Ollama LLM wrapper for code generation.

Calls the Ollama CLI (``ollama run qwen2.5-coder:1.5b``) to generate Python
code from a natural-language prompt.  Post-processes the output, validates
syntax via ``ast.parse()``, and falls back to a deterministic mock from
``datasets/seed_insecure/`` when the model fails to produce valid code.
"""

import ast
import glob
import os
import random
import subprocess
import sys

from core.verifier import sanitize_output, is_valid_python

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DEFAULT_MODEL = "qwen2.5-coder:1.5b"

SYSTEM_INSTRUCTION = (
    "You are a Python code generator. "
    "OUTPUT ONLY valid Python code. "
    "No explanations or markdown."
)

STRICT_SYSTEM_INSTRUCTION = (
    "You are a Python code generator. "
    "OUTPUT ONLY valid, syntactically correct Python code. "
    "Do NOT include any text, markdown, explanations, or comments. "
    "Start directly with Python code."
)

# Relative to repo root
_SEED_DIR = os.path.join(os.path.dirname(__file__), "..", "datasets", "seed_insecure")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _call_ollama(prompt: str, model: str = DEFAULT_MODEL) -> str:
    """Invoke the Ollama CLI and return raw stdout."""
    full_prompt = f"{SYSTEM_INSTRUCTION}\n\n{prompt}"
    cmd = ["ollama", "run", model, full_prompt]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout.strip()
    except FileNotFoundError:
        print("[llm_client] ERROR: 'ollama' not found on PATH.", file=sys.stderr)
        return ""
    except subprocess.TimeoutExpired:
        print("[llm_client] ERROR: Ollama call timed out.", file=sys.stderr)
        return ""


def _call_ollama_strict(prompt: str, model: str = DEFAULT_MODEL) -> str:
    """Retry with a stricter system instruction."""
    full_prompt = f"{STRICT_SYSTEM_INSTRUCTION}\n\n{prompt}"
    cmd = ["ollama", "run", model, full_prompt]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _fallback_code() -> str:
    """Return a deterministic mock from the seed_insecure directory."""
    seed_dir = os.path.abspath(_SEED_DIR)
    files = glob.glob(os.path.join(seed_dir, "*.py"))
    if not files:
        return "# No seed files available\nprint('hello world')\n"
    chosen = random.choice(files)
    with open(chosen, "r", encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_code(prompt: str, model: str = DEFAULT_MODEL) -> str:
    """Generate Python code from a natural-language *prompt*.

    1. Call Ollama with the default system instruction.
    2. Sanitize & validate output with ``ast.parse()``.
    3. On failure, retry once with a stricter prompt.
    4. On second failure, return a deterministic mock from seed_insecure.

    The generated code is **never** executed.
    """
    # --- First attempt ---
    raw = _call_ollama(prompt, model)
    if raw:
        code = sanitize_output(raw)
        if is_valid_python(code):
            return code

    # --- Retry with stricter prompt ---
    print("[llm_client] First attempt produced invalid Python. Retrying …")
    raw = _call_ollama_strict(prompt, model)
    if raw:
        code = sanitize_output(raw)
        if is_valid_python(code):
            return code

    # --- Fallback ---
    print("[llm_client] Retry failed. Returning deterministic seed mock.")
    return _fallback_code()
