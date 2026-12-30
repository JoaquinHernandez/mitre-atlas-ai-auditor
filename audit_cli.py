#!/usr/bin/env python3
"""CLI for MITRE ATLAS AI Security Auditor."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from atlas_auditor.atlas_sync import load_atlas_catalog, sync_atlas_data
from atlas_auditor.scanner import (
    SEVERITY_RANK,
    fetch_github_repos,
    scan_directory,
    scan_github_repo,
    write_reports,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit AI repos against MITRE ATLAS (atlas.mitre.org)")
    parser.add_argument("--sync-atlas", action="store_true", help="Refresh local MITRE ATLAS YAML catalog")
    parser.add_argument("--path", type=Path, help="Local directory to audit")
    parser.add_argument("--github-repo", help="Single GitHub repo (owner/name)")
    parser.add_argument("--github-user", help="Audit public repos for a GitHub username")
    parser.add_argument("--max-repos", type=int, default=10, help="Max repos when using --github-user")
    parser.add_argument("--out-dir", type=Path, default=Path("reports"), help="Output directory for reports")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit with code 1 if findings meet or exceed this severity",
    )
    args = parser.parse_args()

    if args.sync_atlas:
        path = sync_atlas_data()
        print(f"[+] Synced MITRE ATLAS catalog to {path}")

    catalog = load_atlas_catalog()
    print(f"[+] Loaded {len(catalog)} MITRE ATLAS techniques from atlas.mitre.org dataset")

    findings = []
    if args.path:
        print(f"[*] Auditing local path: {args.path}")
        findings.extend(scan_directory(args.path, args.path.name, catalog))

    if args.github_repo:
        print(f"[*] Auditing GitHub repo: {args.github_repo}")
        findings.extend(scan_github_repo(args.github_repo, catalog))

    if args.github_user:
        token = os.getenv("GITHUB_TOKEN")
        repos = fetch_github_repos(args.github_user, args.max_repos, token=token)
        for repo in repos:
            print(f"[*] Auditing GitHub repo: {repo}")
            try:
                findings.extend(scan_github_repo(repo, catalog))
            except Exception as exc:
                print(f"[!] Skipped {repo}: {exc}")

    if args.path or args.github_repo or args.github_user:
        write_reports(findings, args.out_dir)
        print(f"[+] Audit complete: {len(findings)} finding(s). Reports saved to {args.out_dir}/")

    if args.fail_on and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
