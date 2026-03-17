# VeriPipe – Security Evaluation of LLM-Generated Python Code

A modular Python framework that evaluates the **security** of LLM-generated Python code using static analysis (Bandit), ML-based vulnerability prediction, and MongoDB persistence.

## Quick Start (Windows)

### 1. Prerequisites

- **Python 3.8+** installed
- **MongoDB** running locally on `localhost:27017`
- **Ollama** installed with model pulled:
  ```
  ollama pull qwen2.5-coder:1.5b
  ```

### 2. Set Up Virtual Environment

```powershell
cd e:\5Credit
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```powershell
pip install -r requirements.txt
```

> Bandit is included in `requirements.txt`. No separate install needed.

### 4. Train the Model

```powershell
python main.py train
```

This will:
- Download a small CodeSearchNet Python subset (or use synthetic fallback)
- Combine with 15 handcrafted vulnerable samples from `datasets/seed_insecure/`
- Train a RandomForest classifier → saves to `models/vuln_predictor.joblib`
- Write model metrics to MongoDB `veripipe.models`

### 5. Scan a Project

```powershell
python main.py scan demo_project/
```

This will:
- Run Bandit on each `.py` file
- Run the trained ML classifier on each file
- Print a console summary (SAFE / SUSPICIOUS / VULNERABLE)
- Save PNG charts to `reports/`
- Persist results to MongoDB `veripipe.scans`

### 6. Generate Code via LLM

```powershell
python main.py generate "write a function that reads a CSV file"
```

This will call Ollama (`qwen2.5-coder:1.5b`), validate the output via `ast.parse()`, and print the generated code.

### 7. Generate and Scan Code (Full Pipeline)

```powershell
python main.py generate-and-scan "write a Python function that takes user input and executes it as a system command"
```

This combined command will:
- Generate code using Ollama.
- Save it to an isolated temporary `.py` file in `generated_code/`.
- Immediately run Bandit and the ML model against it.
- Show you the vulnerability report before you decide whether to use the code.

## Project Structure

```
5Credit/
├── core/
│   ├── llm_client.py         # Ollama CLI wrapper + fallback
│   ├── scanner.py             # Bandit integration
│   ├── feature_extractor.py   # TF-IDF + AST + Bandit features
│   ├── ml_model.py            # sklearn RandomForest train/predict
│   ├── storage.py             # MongoDB persistence
│   ├── verifier.py            # ast.parse validation
│   └── analysis.py            # PNG chart generation
├── tasks/security/
│   └── task.py                # Security scan orchestrator
├── datasets/seed_insecure/    # 15 handcrafted vulnerable .py files
├── demo_project/              # Sample project for scanning
├── models/                    # Saved ML models (.joblib)
├── reports/                   # Generated PNG charts
├── tests/                     # Unit tests
├── train.py                   # Training entrypoint
├── main.py                    # CLI entrypoint
├── requirements.txt
└── README.md
```

## Running Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests/ -v
```

## Safety

- Generated and scanned code is **never executed**
- All LLM output is validated via `ast.parse()` only
- Bandit runs as an external process on static files
