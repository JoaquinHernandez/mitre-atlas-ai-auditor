"""Scans local directories or GitHub repositories against MITRE ATLAS rules."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
import requests

from atlas_auditor.rules import ATLAS_RULES, AtlasRule

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".atlas_cache"}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Finding:
    repo: str
    file: str
    line: int
    rule_id: str
    atlas_id: str
    atlas_name: str
    atlas_url: str
    tactic: str
    severity: str
    title: str
    snippet: str
    remediation: str


def scan_directory(
    target_dir: Path,
    repo_label: str,
    atlas_catalog: dict[str, dict[str, Any]],
) -> list[Finding]:
    """Walk a repository and check every file one-by-one against MITRE ATLAS rules."""
    findings: list[Finding] = []

    for path in target_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue

        rel_path = str(path.relative_to(target_dir))
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lines = content.splitlines()
        for rule in ATLAS_RULES:
            if not _matches_glob(path.name, rule):
                continue
            for idx, line in enumerate(lines, start=1):
                if rule.pattern.search(line):
                    meta = atlas_catalog.get(rule.atlas_id, {})
                    findings.append(
                        Finding(
                            repo=repo_label,
                            file=rel_path,
                            line=idx,
                            rule_id=rule.rule_id,
                            atlas_id=rule.atlas_id,
                            atlas_name=meta.get("name", rule.title),
                            atlas_url=meta.get("url", f"https://atlas.mitre.org/techniques/{rule.atlas_id}"),
                            tactic=rule.tactic,
                            severity=rule.severity,
                            title=rule.title,
                            snippet=line.strip()[:160],
                            remediation=rule.remediation,
                        )
                    )
    return findings


def _matches_glob(filename: str, rule: AtlasRule) -> bool:
    return any(filename.endswith(g) or filename == g for g in rule.file_globs)


def fetch_github_repos(username: str, max_repos: int = 10, token: str | None = None) -> list[str]:
    """List public repositories for a GitHub username via the GitHub REST API."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/users/{username}/repos?sort=updated&per_page={max_repos}"
    resp = requests.get(url, headers=headers, timeout=20)
    resp.raise_for_status()
    return [r["full_name"] for r in resp.json() if not r.get("archived")]


def scan_github_repo(
    full_name: str,
    atlas_catalog: dict[str, dict[str, Any]],
) -> list[Finding]:
    """Shallow-clone a GitHub repository into a temp directory and audit it."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="atlas_scan_"))
    try:
        repo_url = f"https://github.com/{full_name}.git"
        subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(tmp_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        return scan_directory(tmp_dir, full_name, atlas_catalog)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def write_reports(findings: list[Finding], out_dir: Path) -> None:
    """Export JSON, Markdown, and SARIF 2.1.0 reports."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. JSON
    (out_dir / "atlas_report.json").write_text(
        json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8"
    )

    # 2. Markdown
    md_lines = [
        "# MITRE ATLAS AI Security Audit Report",
        "",
        f"Total findings: **{len(findings)}**",
        "",
        "| Severity | ATLAS ID | Technique Page | Repo / File | Line | Issue |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        md_lines.append(
            f"| **{f.severity}** | `{f.atlas_id}` | [{f.atlas_name}]({f.atlas_url}) | `{f.repo}:{f.file}` | {f.line} | {f.title} |"
        )
    (out_dir / "atlas_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # 3. SARIF 2.1.0 (for GitHub Code Scanning)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mitre-atlas-ai-auditor",
                        "informationUri": "https://atlas.mitre.org",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "shortDescription": {"text": f"{r.atlas_id}: {r.title}"},
                                "helpUri": f"https://atlas.mitre.org/techniques/{r.atlas_id}",
                            }
                            for r in ATLAS_RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity in ("CRITICAL", "HIGH") else "warning",
                        "message": {"text": f"[{f.atlas_id}] {f.title} — {f.remediation} ({f.atlas_url})"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    (out_dir / "results.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")
