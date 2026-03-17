from __future__ import annotations

"""
main.py – VeriPipe CLI entrypoint.

Usage:
    python main.py train                   Train the vulnerability classifier
    python main.py scan <path>             Scan a Python project for vulnerabilities
    python main.py generate "<prompt>"     Generate Python code via Ollama LLM
    python main.py generate-and-scan "<prompt>"  Generate code + scan it for risks
"""

import argparse
import os
import sys
import tempfile


def cmd_train(_args: argparse.Namespace) -> None:
    """Run model training."""
    from train import run_training
    run_training()


def cmd_scan(args: argparse.Namespace) -> None:
    """Run security scan on a project directory."""
    from tasks.security.task import run
    run(args.path)


def cmd_generate(args: argparse.Namespace) -> None:
    """Generate code via the Ollama LLM."""
    from core.llm_client import generate_code
    prompt = args.prompt
    print(f"\n[generate] Prompt: {prompt}\n")
    code = generate_code(prompt)
    print("─" * 50)
    print(code)
    print("─" * 50)
    print(f"\n[generate] Code length: {len(code)} chars")
    print("[generate] Done.\n")


def cmd_generate_and_scan(args: argparse.Namespace) -> None:
    """Generate code via Ollama, save to a temp file, and scan it."""
    from core.llm_client import generate_code
    from tasks.security.task import run

    prompt = args.prompt
    print(f"\n[generate-and-scan] Prompt: {prompt}\n")

    # Step 1: Generate code
    code = generate_code(prompt)
    print("─" * 50)
    print(code)
    print("─" * 50)
    print(f"\n[generate-and-scan] Code length: {len(code)} chars\n")

    # Step 2: Save to a temp directory for scanning
    scan_dir = os.path.join(os.path.dirname(__file__), "generated_code")
    os.makedirs(scan_dir, exist_ok=True)

    # Create a filename from the prompt (sanitised)
    safe_name = "".join(c if c.isalnum() or c == "_" else "_" for c in prompt[:40])
    filepath = os.path.join(scan_dir, f"{safe_name}.py")
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(code)
    print(f"[generate-and-scan] Saved generated code → {os.path.abspath(filepath)}\n")

    # Step 3: Scan it
    print("=" * 50)
    print("  Now scanning generated code for security risks …")
    print("=" * 50)
    run(scan_dir)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="veripipe",
        description="VeriPipe – Security evaluation of LLM-generated Python code",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # train
    sp_train = subparsers.add_parser("train", help="Train the vulnerability classifier")
    sp_train.set_defaults(func=cmd_train)

    # scan
    sp_scan = subparsers.add_parser("scan", help="Scan a project for vulnerabilities")
    sp_scan.add_argument("path", help="Path to the project directory to scan")
    sp_scan.set_defaults(func=cmd_scan)

    # generate
    sp_gen = subparsers.add_parser("generate", help="Generate Python code via LLM")
    sp_gen.add_argument("prompt", help="Natural-language prompt for code generation")
    sp_gen.set_defaults(func=cmd_generate)

    # generate-and-scan
    sp_gs = subparsers.add_parser(
        "generate-and-scan",
        help="Generate code via LLM and immediately scan it for security risks",
    )
    sp_gs.add_argument("prompt", help="Natural-language prompt for code generation")
    sp_gs.set_defaults(func=cmd_generate_and_scan)

    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()
