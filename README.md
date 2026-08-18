# DevDoctor

Fast, dependency-free repository health checks for developers and CI.

DevDoctor is intentionally small: it gives useful repository hygiene checks without requiring a hosted service. It is designed to run the same way locally and in GitHub Actions.

## What it checks

- possible leaked secrets and tokens
- oversized files that can bloat repositories
- common dependency manifests
- uncommitted Git changes
- a simple 0–100 health score
- JSON output for CI and automation

## Install

```bash
python -m pip install devdoctor
```

## Use

```bash
devdoctor .
devdoctor . --threshold-mb 25
devdoctor . --json
```

A high-severity finding makes the command exit with code `1`. Invalid paths or invalid thresholds exit with code `2`. Informational findings do not fail CI.

## GitHub Action

```yaml
name: DevDoctor

on:
  pull_request:
  push:

jobs:
  devdoctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: YOUR_GITHUB_USERNAME/devdoctor@v1
```

Replace `YOUR_GITHUB_USERNAME` with your GitHub username after publishing the repository.

## Project goals

DevDoctor is designed as an open-source developer utility with a low barrier to contribution. Future modules can add ecosystem-specific dependency checks, license checks, dead-code hints, richer GitHub annotations, and editor integrations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Small fixes, tests, documentation improvements, and new ecosystem detectors are welcome.

## Security

Please do not report undisclosed vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

MIT.
