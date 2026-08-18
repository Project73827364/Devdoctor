from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "generic-api-key",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|token|password)\s*[:=]\s*['\"]?"
            r"[A-Za-z0-9_\-/.+=]{16,}"
        ),
    ),
]

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
}
TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".java",
    ".kt",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".cpp",
    ".c",
    ".h",
    ".hpp",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".txt",
    ".md",
    ".xml",
    ".sh",
    ".ps1",
}
TEXT_NAMES = {".env", ".env.local", ".env.production", ".env.development"}


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    detail: str
    severity: str


def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def iter_files(root: Path) -> Iterable[Path]:
    """Yield regular files while skipping common generated/dependency directories."""
    if not root.is_dir():
        return
    for path in root.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        try:
            if path.is_file() and not path.is_symlink():
                yield path
        except OSError:
            continue


def scan_large_files(root: Path, threshold_mb: float = 10.0) -> list[Finding]:
    if threshold_mb <= 0:
        raise ValueError("threshold_mb must be greater than 0")
    threshold = threshold_mb * 1024 * 1024
    findings: list[tuple[int, Finding]] = []
    for path in iter_files(root):
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size >= threshold:
            finding = Finding(
                "large-file",
                _relative(path, root),
                f"{size / 1024 / 1024:.1f} MiB",
                "medium",
            )
            findings.append((size, finding))
    findings.sort(key=lambda item: item[0], reverse=True)
    return [finding for _, finding in findings]


def scan_secrets(root: Path, max_bytes: int = 2_000_000) -> list[Finding]:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be greater than 0")
    findings: list[Finding] = []
    for path in iter_files(root):
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in TEXT_NAMES:
            continue
        try:
            if path.stat().st_size > max_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeError):
            continue
        for kind, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(Finding("secret", _relative(path, root), f"possible {kind}", "high"))
                break
    return findings


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


def find_dependency_hints(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    requirements = root / "requirements.txt"
    if requirements.exists():
        try:
            lines = requirements.read_text(encoding="utf-8", errors="ignore").splitlines()
            deps = []
            for line in lines:
                line = line.strip()
                if not line or line.startswith(("#", "-r", "--")):
                    continue
                name = re.split(r"[<>=!~;\[]", line, maxsplit=1)[0].strip()
                if name:
                    deps.append(name)
            findings.append(Finding("dependency-info", "requirements.txt", f"{len(deps)} requirements detected", "info"))
        except OSError:
            pass

    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        findings.append(Finding("dependency-info", "pyproject.toml", "Python project manifest detected", "info"))

    package_json = root / "package.json"
    if package_json.exists():
        data = read_json(package_json)
        count = 0
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            value = data.get(key, {})
            if isinstance(value, dict):
                count += len(value)
        findings.append(Finding("dependency-info", "package.json", f"{count} npm dependencies declared", "info"))

    for name in ("Cargo.toml", "go.mod", "Gemfile", "pom.xml"):
        if (root / name).exists():
            findings.append(Finding("dependency-info", name, "dependency manifest detected", "info"))

    return findings


def git_status(root: Path) -> list[Finding]:
    try:
        out = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if out.returncode != 0:
        return []
    changed = [line for line in out.stdout.splitlines() if line.strip()]
    if changed:
        return [Finding("git", ".git", f"{len(changed)} uncommitted change(s)", "info")]
    return []


def run_scan(root: str | Path, large_file_mb: float = 10.0) -> list[Finding]:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    return [
        *scan_secrets(root),
        *scan_large_files(root, large_file_mb),
        *find_dependency_hints(root),
        *git_status(root),
    ]


def score(findings: list[Finding]) -> int:
    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    return max(0, 100 - high * 25 - medium * 7)


def to_json(findings: list[Finding]) -> dict:
    return {"score": score(findings), "findings": [asdict(f) for f in findings]}
