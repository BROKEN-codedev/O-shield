"""Exercise batch comparisons through the offline CLI entry point."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys

import pytest


def run_cli(*args, cwd=None):
    command = Path(__file__).resolve().parents[1] / "cli.py"
    return subprocess.run(
        [sys.executable, str(command), *map(str, args)], cwd=cwd,
        capture_output=True, text=True, check=False, timeout=8,
    )


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def endpoint(label, before="before.json", after="after.json"):
    return {"label": label, "before": before, "after": after}


@pytest.fixture
def captures(tmp_path):
    fields = [
        ["Content-Type", "text/html"],
        ["Referrer-Policy", "no-referrer"],
        ["Strict-Transport-Security", "max-age=86400"],
        ["Set-Cookie", "session=private-synthetic-value; Secure; SameSite=Lax"],
    ]
    base = {"https_outcome": "not_attempted"}
    write_json(tmp_path / "before.json", {
        **base, "checked_at": "2026-12-09T10:00:00+05:30", "headers": fields,
    })
    write_json(tmp_path / "after.json", {
        **base, "checked_at": "2026-12-09T00:45:00-04:00", "response_scheme": "https",
        "headers": [
            ["Content-Type", "text/html"],
            ["Referrer-Policy", "unsafe-url"],
            ["Strict-Transport-Security", "max-age=86400"],
            ["Set-Cookie", "session=private-synthetic-value; Secure; HttpOnly; SameSite=Lax"],
            ["X-Content-Type-Options", "nosniff"],
        ],
    })
    write_json(tmp_path / "incomplete.json", {
        **base, "checked_at": "2026-12-10T00:00:00Z",
    })
    return tmp_path


def test_batch_matches_single_pair_and_prioritizes_regressions(captures):
    manifest = write_json(captures / "manifest.json", {"endpoints": [
        endpoint("later-missing-evidence", "after.json", "incomplete.json"),
        endpoint("booking-login"),
    ]})
    separate_cwd = captures / "cwd"
    separate_cwd.mkdir()
    batch = run_cli("compare-batch", manifest, "--json", cwd=separate_cwd)
    assert batch.returncode == 0, batch.stderr
    assert not batch.stderr
    data = json.loads(batch.stdout)
    assert data["schema_version"] == "1.0"
    assert data["run_status"] == "complete"
    assert data["totals"]["compared"] == 2
    assert data["totals"]["regressed"] == 1
    assert data["totals"]["fixed"] == 2
    assert data["totals"]["newly_assessed"] == 2
    assert data["totals"]["no_longer_assessed"] > 0
    for entry, paths in zip(data["endpoints"], [
        ("after.json", "incomplete.json"), ("before.json", "after.json"),
    ], strict=True):
        assert entry["status"] == "compared" and entry["reason"] is None
        single = run_cli("compare-files", *(captures / name for name in paths), "--json")
        assert single.returncode == 0
        pair = json.loads(single.stdout)
        assert "run_status" not in pair
        assert pair["changes"] == entry["changes"]
        for side in ("before", "after"):
            assert pair[side]["findings"] == entry[side]["findings"]
            assert pair[side]["observed_at"] == entry[side]["observed_at"]
            assert entry[side]["coverage"] == {
                "assessed": pair[side]["score"]["assessed"],
                "applicable": pair[side]["score"]["total"],
                "percent": pair[side]["score"]["coverage"],
            }
    text = run_cli("compare-batch", manifest)
    assert text.returncode == 0
    assert text.stdout.index("booking-login") < text.stdout.index("later-missing-evidence")
    assert "Before coverage:" in text.stdout and "After coverage:" in text.stdout
    assert "regressed: Referrer-Policy" in text.stdout
    assert "newly assessed: Strict-Transport-Security" in text.stdout
    assert "lost evidence:" in text.stdout
    assert "fixed: X-Content-Type-Options" in text.stdout
    assert "Before evidence:" in text.stdout and "After evidence:" in text.stdout
    assert "Next step:" in text.stdout and "Score" not in text.stdout
    labels = {
        "regressed": "regressed", "fixed": "fixed", "newly_assessed": "newly assessed",
        "no_longer_assessed": "lost evidence", "other": "other change",
    }
    for entry in data["endpoints"]:
        for change in entry["changes"]:
            before = change["before_status"] or "not in report"
            after = change["after_status"] or "not in report"
            assert f'{labels[change["kind"]]}: {change["title"]} ({before} -> {after})' in text.stdout
    assert text.stdout.index("regressed:") < text.stdout.index("fixed:")
    for output in (batch.stdout, text.stdout):
        assert str(captures) not in output and "private-synthetic-value" not in output


def test_incomplete_wins_over_regression_and_reports_safe_reasons(captures):
    write_json(captures / "oversize.json", {"extra": "x" * 65536})
    (captures / "not-json.txt").write_text("private-invalid-input", encoding="utf-8")
    (captures / "directory").mkdir()
    manifest = write_json(captures / "private-manifest.json", {"endpoints": [
        endpoint("missing", before="private-file.json"),
        endpoint("invalid", after="not-json.txt"),
        endpoint("nonregular", after="directory"),
        endpoint("reversed", "after.json", "before.json"),
        endpoint("too-large", after="oversize.json"),
        endpoint("successful"),
    ]})
    batch = run_cli("compare-batch", manifest, "--json", "--fail-on-regression")
    assert batch.returncode == 1
    data = json.loads(batch.stdout)
    assert data["run_status"] == "incomplete"
    assert data["totals"]["compared"] == 1 and data["totals"]["not_compared"] == 5
    assert data["totals"]["regressed"] == 1
    assert [row["reason"] for row in data["endpoints"]] == [
        "missing_file", "invalid_capture", "nonregular_file", "reversed_capture_order",
        "file_too_large", None,
    ]
    for row in data["endpoints"][:-1]:
        assert row["status"] == "not_compared"
        assert row["before"] is None and row["after"] is None and row["changes"] == []
    output = batch.stdout + batch.stderr
    for raw in (str(captures), "private-manifest", "private-invalid-input", "private-file", "oversize.json"):
        assert raw not in output
    human = run_cli("compare-batch", manifest, "--fail-on-regression")
    assert human.returncode == 1 and "not compared" in human.stdout
    assert "capture order" in human.stdout


@pytest.mark.parametrize(("fail", "regression", "expected"), [
    (False, True, 0),
    (True, True, 3),
    (True, False, 0),
])
def test_regression_exit_option(captures, fail, regression, expected):
    after = "after.json" if regression else "before.json"
    manifest = write_json(captures / "manifest.json", {"endpoints": [endpoint("login", after=after)]})
    options = ["--fail-on-regression"] if fail else []
    result = run_cli("compare-batch", manifest, "--json", *options)
    assert result.returncode == expected
    assert bool(json.loads(result.stdout)["totals"]["regressed"]) is regression


@pytest.mark.parametrize("manifest_data", [
    [],
    {"endpoints": []},
    {"endpoints": [endpoint("same"), endpoint("same")]},
    {"endpoints": [endpoint("same"), endpoint("SAME")]},
    {"endpoints": [endpoint("https://private.example/path")]},
    {"endpoints": [endpoint("a" * 65)]},
    {"endpoints": [endpoint("site", after="")]},
    {"endpoints": [endpoint("site", after="https://private.example/path")]},
    {"endpoints": [endpoint("site", after="bad\x00path")]},
    {"endpoints": [endpoint("site", after="x" * 1025)]},
    {"endpoints": [endpoint(f"site-{i}") for i in range(33)]},
    {"endpoints": [endpoint("site")], "private_extra": True},
    {"endpoints": [{"label": "site", "before": "before.json", "after": 5}]},
])
def test_invalid_manifest_has_no_report(tmp_path, manifest_data):
    manifest = write_json(tmp_path / "private-manifest.json", manifest_data)
    result = run_cli("compare-batch", manifest, "--json")
    assert result.returncode == 2 and not result.stdout
    assert "manifest" in result.stderr.lower()
    assert str(tmp_path) not in result.stderr and "private" not in result.stderr


@pytest.mark.parametrize("payload", [
    b"{",
    b'{"endpoints":[],"endpoints":[{"label":"valid","before":"a","after":"b"}]}',
    b" " * (64 * 1024 + 1),
    b"[" * 2000 + b"]" * 2000,
    b"\xff",
])
def test_invalid_manifest_contents_are_redacted(tmp_path, payload):
    path = tmp_path / "private-file.json"
    path.write_bytes(payload)
    result = run_cli("compare-batch", path, "--json")
    assert result.returncode == 2 and not result.stdout
    assert "manifest" in result.stderr.lower() and "private-file" not in result.stderr


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO requires POSIX")
def test_fifo_manifest_and_capture_are_rejected_without_blocking(captures):
    fifo = captures / "fifo"
    os.mkfifo(fifo)
    invalid = run_cli("compare-batch", fifo, "--json")
    assert invalid.returncode == 2 and not invalid.stdout
    manifest = write_json(captures / "manifest.json", {"endpoints": [endpoint("fifo", after="fifo")]})
    result = run_cli("compare-batch", manifest, "--json")
    assert result.returncode == 1
    assert json.loads(result.stdout)["endpoints"][0]["reason"] == "nonregular_file"


def test_unreadable_capture_and_manifest_are_redacted(captures, monkeypatch, capsys):
    import errno

    from cli import main

    manifest = write_json(captures / "manifest.json", {"endpoints": [endpoint("login")]})
    original_open = os.open

    def refuse(path, flags, *args, **kwargs):
        if Path(path) == captures / "after.json":
            raise PermissionError(errno.EACCES, "private path refused", path)
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", refuse)
    assert main(["compare-batch", str(manifest), "--json"]) == 1
    output = capsys.readouterr()
    assert json.loads(output.out)["endpoints"][0]["reason"] == "unreadable_file"
    assert "private" not in output.err
    assert main(["compare-batch", str(captures / "after.json"), "--json"]) == 2
    output = capsys.readouterr()
    assert not output.out and "private" not in output.err


def test_manifest_rejects_duplicates_before_opening_any_capture(captures, monkeypatch):
    from scanner import batch

    manifest = write_json(captures / "manifest.json", {"endpoints": [
        endpoint("valid"), endpoint("duplicate"), endpoint("DUPLICATE"),
    ]})

    def unexpected_comparison(*_paths):
        pytest.fail("Capture comparison ran before the entire manifest was validated.")

    monkeypatch.setattr(batch, "compare_observation_files", unexpected_comparison)
    with pytest.raises(batch.InvalidManifest):
        batch.compare_batch(manifest)


def test_manifest_allows_32_endpoints_and_absolute_local_capture_paths(captures):
    manifest = write_json(captures / "manifest.json", {"endpoints": [
        endpoint(f"endpoint-{i}", str(captures / "before.json"), "before.json")
        for i in range(32)
    ]})
    result = run_cli("compare-batch", manifest, "--json", "--fail-on-regression")
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["totals"]["endpoints"] == report["totals"]["compared"] == 32
    assert not any(entry["changes"] for entry in report["endpoints"])
    assert str(captures) not in result.stdout


@pytest.mark.parametrize("name", ["//share.invalid/private-manifest.json", r"\/share.invalid/private-manifest.json"])
def test_explicit_network_manifest_path_is_rejected_before_access(monkeypatch, name):
    from scanner import batch

    def unexpected_read(*_args):
        pytest.fail("An explicit network path was passed to the local file reader.")

    monkeypatch.setattr(batch, "read_bounded_file", unexpected_read)
    with pytest.raises(batch.InvalidManifest):
        batch.compare_batch(Path(name))


def test_batch_text_keeps_fixed_remediation_and_explains_new_evidence(captures):
    manifest = write_json(captures / "manifest.json", {"endpoints": [endpoint("booking-login")]})
    result = run_cli("compare-batch", manifest)
    single = run_cli("compare-files", captures / "before.json", captures / "after.json", "--json")
    assert result.returncode == single.returncode == 0
    before = {finding["id"]: finding for finding in json.loads(single.stdout)["before"]["findings"]}

    findings = re.split(r"\n  (?=\S)", result.stdout)
    fixed = next(block for block in findings if block.startswith("fixed: X-Content-Type-Options"))
    assert "potential_weakness -> passed" in fixed
    assert f'Keep it: {before["x-content-type-options"]["remediation"]}' in fixed
    assert "Next step:" not in fixed

    newly_assessed = next(
        block for block in findings if block.startswith("newly assessed: Strict-Transport-Security")
    )
    assert "inconclusive -> passed" in newly_assessed
    assert f'Before evidence: {before["strict-transport-security"]["evidence"]}' in newly_assessed
    assert "Capture tip: Record the same inputs for this check in both captures." in newly_assessed
    assert "Keep it:" not in newly_assessed
