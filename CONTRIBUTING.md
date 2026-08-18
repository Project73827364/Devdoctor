# Contributing to DevDoctor

Thanks for helping improve DevDoctor.

## Development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e '.[test]'
pytest -q
python -m devdoctor .
```

## Good first contributions

- add tests for an existing detector
- improve false-positive handling
- add support for another dependency manifest
- improve JSON output
- improve documentation
- add platform-specific CI coverage

Please keep changes focused and include tests for behavior changes.
