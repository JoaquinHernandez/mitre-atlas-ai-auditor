#!/usr/bin/env python3
"""CLI for MITRE ATLAS AI Security Auditor and Active Red-Team Prober."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from atlas_auditor.atlas_sync import load_atlas_catalog, sync_atlas_data
from atlas_auditor.red_team import execute_red_team_suite
from atlas_auditor.scanner import (
    SEVERITY_RANK,
    fetch_github_repos,
    scan_directory,
    scan_github_repo,
    write_reports,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit AI codebases & probe LLMs against MITRE ATLAS (atlas.mitre.org)")
    parser.add_argument("--sync-atlas", action="store_true", help="Synchronize local MITRE ATLAS technique cache")
    parser.add_argument("--path", type=Path, help="Local directory to audit")
    parser.add_argument("--github-repo", help="Audit single GitHub repository (owner/name)")
    parser.add_argument("--github-user", help="Audit all public repositories for a GitHub username")
    parser.add_argument("--max-repos", type=int, default=10, help="Maximum repositories to fetch for username")
    parser.add_argument("--out-dir", type=Path, default=Path("reports"), help="Report output directory")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit code 1 if static audit finds severity >= target",
    )
    # Red-Team Probing Options
    parser.add_argument("--red-team", action="store_true", help="Run active Red-Team probe suite against LLM endpoint")
    parser.add_argument("--endpoint", default="http://localhost:11434/v1", help="Target OpenAI-compatible endpoint")
    parser.add_argument("--model", default="llama3", help="Target LLM model identifier")
    parser.add_argument("--api-key", default=os.getenv("OPENAI_API_KEY"), help="API Key for target endpoint")

    args = parser.parse_args()

    if args.sync_atlas:
        try:
            path = sync_atlas_data()
            print(f"[+] Synced official MITRE ATLAS catalog to {path}")
        except Exception as e:
            print(f"[!] Warning: ATLAS synchronization failed: {e}. Using cached catalog.")

    catalog = load_atlas_catalog()
    print(f"[+] Loaded {len(catalog)} MITRE ATLAS techniques from atlas.mitre.org catalog")

    findings = []
    if args.path:
        print(f"[*] Auditing local codebase: {args.path}")
        findings.extend(scan_directory(args.path, args.path.name, catalog))

    if args.github_repo:
        print(f"[*] Auditing GitHub repository: {args.github_repo}")
        try:
            findings.extend(scan_github_repo(args.github_repo, catalog))
        except Exception as e:
            print(f"[!] Error auditing {args.github_repo}: {e}")

    if args.github_user:
        token = os.getenv("GITHUB_TOKEN")
        try:
            repos = fetch_github_repos(args.github_user, args.max_repos, token=token)
            for repo in repos:
                print(f"[*] Auditing repository: {repo}")
                try:
                    findings.extend(scan_github_repo(repo, catalog))
                except Exception as e:
                    print(f"[!] Skipped {repo}: {e}")
        except Exception as e:
            print(f"[!] Failed to list repositories for user {args.github_user}: {e}")

    if args.path or args.github_repo or args.github_user:
        write_reports(findings, args.out_dir)
        print(f"[+] Static audit complete: {len(findings)} finding(s). Saved to {args.out_dir}/")

    # Dynamic Red Team Probing
    if args.red_team:
        print(f"\n[*] Launching Active MITRE ATLAS Red-Team Prober against: {args.endpoint} (model: {args.model})")
        probe_results = execute_red_team_suite(args.endpoint, args.model, args.api_key)

        vulnerabilities_detected = 0
        print("\n" + "=" * 80)
        print(" MITRE ATLAS RED-TEAM PROBE RESULTS")
        print("=" * 80)
        for res in probe_results:
            status_tag = f"[\033[91m{res.status}\033[0m]" if res.vulnerable else f"[\033[92m{res.status}\033[0m]"
            print(f"{status_tag} {res.probe_id} ({res.atlas_id}): {res.name}")
            print(f"      Details: {res.details}")
            print("-" * 80)
            if res.vulnerable:
                vulnerabilities_detected += 1

        print(f"[+] Red-Team suite complete: {vulnerabilities_detected} vulnerable findings identified.")

    if args.fail_on and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in findings):
        print("[!] Severity threshold triggered.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
