# MITRE ATLAS AI Security Auditor

Automated security auditor that syncs directly with the official **MITRE ATLAS** (`atlas.mitre.org`) dataset (`mitre-atlas/atlas-data`) and audits local AI projects or GitHub repositories one by one for AI/LLM/Agentic weaknesses.
<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/ef05d760-d86a-472b-af96-74ea8f1b278c" />

## Capabilities
- **Live MITRE ATLAS Sync**: Downloads `dist/ATLAS-latest.yaml` directly from MITRE's official repository and maps findings to `https://atlas.mitre.org/techniques/<ID>`.
- **GitHub & Local Scanning**: Audit a local directory, a single GitHub repository, or all public repositories under a GitHub username.
- **One-by-One Technique Checks**: Evaluates Prompt Injection, Indirect Injection, Agent Tool Poisoning, RAG Poisoning, Unpinned/Unsafe Model Loading (`pickle`/`torch.load`), Exposed AI Services, Hardcoded AI Credentials, and Cost Harvesting (missing rate limits/max_tokens).
- **CI/CD Ready**: Exports **Markdown**, **JSON**, and **SARIF** reports with `--fail-on` severity gates.
- 
<img width="2283" height="803" alt="image" src="https://github.com/user-attachments/assets/82cb58bf-036a-4ae2-9a13-6745e973b017" />

## Quick Start

```bash
pip install -r requirements.txt

# 1. Sync latest MITRE ATLAS catalog from mitre-atlas/atlas-data
python audit_cli.py --sync-atlas

# 2. Audit a local AI repository
python audit_cli.py --path /path/to/your-ai-project --out-dir reports

# 3. Audit a specific GitHub repository
python audit_cli.py --github-repo JoaquinHernandez/ai-security-auditor --out-dir reports

# 4. Audit all public repositories for a GitHub user
python audit_cli.py --github-user JoaquinHernandez --max-repos 10 --out-dir reports
