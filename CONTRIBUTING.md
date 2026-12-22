# Contributing

Thanks for helping improve JICloud AI Antiva.

## Ground rules

- **Never deserialize or execute model files in the scanner.** The core
  guarantee of this project is zero-deserialization inspection: hashes,
  headers, and ZIP metadata only. Any change that loads a model with
  `torch.load`, `pickle`, `np.load(allow_pickle=True)`, etc. will be rejected.
- Keep `clean` honest: a clean result means "no signal found by the
  implemented checks", never "safe". Do not weaken or overstate findings.
- Prefer small, focused pull requests with tests.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest tests/ -q
```

Python 3.10+ is required. The package lives under `src/ai_antivirus/`.

## Pull requests

1. Add or update tests in `tests/` for behavior changes.
2. Run the full test suite and make sure it passes.
3. Describe what changed, why, and what was verified (test output, manual
   scan example). Note any new false-positive risk.
4. Update `README.md` / `docs/` if user-visible behavior changed.

## Reporting bugs

Use the issue template and include the Antiva version, OS, the scan command,
and the (redacted) JSON report. Do not upload suspicious model files to the
issue tracker — describe the format and header bytes instead.
