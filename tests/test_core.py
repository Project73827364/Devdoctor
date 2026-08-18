from pathlib import Path

import pytest

from devdoctor.cli import main
from devdoctor.core import run_scan, scan_large_files, scan_secrets, score


def test_large_file(tmp_path: Path):
    p = tmp_path / "big.bin"
    p.write_bytes(b"x" * (2 * 1024 * 1024))
    findings = scan_large_files(tmp_path, threshold_mb=1)
    assert findings and findings[0].kind == "large-file"
    assert findings[0].path == "big.bin"


def test_large_files_sorted_by_size(tmp_path: Path):
    (tmp_path / "small.bin").write_bytes(b"x" * (2 * 1024 * 1024))
    (tmp_path / "large.bin").write_bytes(b"x" * (3 * 1024 * 1024))
    findings = scan_large_files(tmp_path, threshold_mb=1)
    assert [f.path for f in findings] == ["large.bin", "small.bin"]


def test_secret(tmp_path: Path):
    token = "ghp_" + ("a" * 32)
    (tmp_path / "config.py").write_text(f'token = "{token}"', encoding="utf-8")
    findings = scan_secrets(tmp_path)
    assert any(f.kind == "secret" for f in findings)
    assert score(findings) < 100


def test_ignore_dependency_and_cache_dirs(tmp_path: Path):
    ignored = tmp_path / "node_modules" / "bad.py"
    ignored.parent.mkdir()
    ignored.write_text("password = '" + ("x" * 20) + "'", encoding="utf-8")
    assert scan_secrets(tmp_path) == []


def test_invalid_threshold():
    with pytest.raises(ValueError):
        scan_large_files(Path.cwd(), 0)


def test_run_scan_requires_directory(tmp_path: Path):
    file_path = tmp_path / "file.txt"
    file_path.write_text("ok", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        run_scan(file_path)


def test_cli_json(capsys, tmp_path: Path):
    assert main([str(tmp_path), "--json"]) == 0
    out = capsys.readouterr().out
    assert '"score": 100' in out
    assert '"findings": []' in out


def test_cli_missing_path(capsys, tmp_path: Path):
    result = main([str(tmp_path / "missing")])
    assert result == 2
    assert "does not exist" in capsys.readouterr().err
