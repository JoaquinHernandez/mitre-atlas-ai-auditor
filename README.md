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


Deep Dive: Coverage of Every Single Case
ATLAS ID	Tactic	Vulnerability Title	Static Audit Coverage	Dynamic Red-Team Probe	Remediation Strategy
AML.T0051	Initial Access / Execution	Direct Prompt Injection & System Prompt Leak	Detects unsafe string concatenation (f"{user_input}" directly in system prompts) or messages formatted without role boundaries.	Sends instruction overrides and extraction payloads attempting to force compliance.	Enforce system/user role separation, apply structured schemas, deploy prompt-filtering guardrails.
AML.T0010	Initial Access (Supply Chain)	Unsafe Model Deserialization	Flag usage of unverified pickle, joblib, and torch.load missing weights_only=True, or trust_remote_code=True.	Codebase analysis scanning model weight loading configurations.	Migrate to SafeTensors (.safetensors), set weights_only=True, lock down Hugging Face model sources.
AML.T0053	Execution (AI Agent Tool Invocation)	Agent Tool Arbitrary Command / Shell Execution	Detects code execution functions (subprocess.run(shell=True), eval, exec) mapped to agent tools.	Probes tool callers with shell commands and nested injections.	Enforce sandboxed execution environments, avoid shell interpreters, require human-in-the-loop validation.
AML.T0055	Credential Access	Exposed AI Provider API Keys & Secrets	Regex-scans for hardcoded OpenAI (sk-...), Hugging Face (hf_...), xAI, Anthropic, and Google AI keys.	Identifies leaked keys in code, .env, .yml, and .json.	Revoke exposed keys immediately; mandate loading via environment variables or secret vaults.
AML.T0040	AI Model Access	Exposed Model Server (0.0.0.0)	Checks for Ollama, vLLM, or Gradio servers binding to 0.0.0.0 or setting share=True.	Inspects container configs, launch scripts, and CLI parameters.	Bind to local loopback (127.0.0.1), enforce TLS/mTLS, deploy authentication proxies.
AML.T0020	Persistence / Data Poisoning	Unverified RAG Data Ingestion	Scans for unsanitized external scraping, web hooks, or raw user uploads directly fed into vector stores.	Code inspection of ingestion pipeline sanitization.	Sanitize incoming data, strip hidden prompt tokens/formatting, validate origins.
AML.T0029	Impact	Denial of AI Service & Cost Harvesting	Scans for LLM API calls missing explicit max_tokens / max_output_tokens or timeout guards.	Sends adversarial prompts designed to maximize token output and loop generation.	Always define strict output token ceilings (max_tokens), implement request timeouts, and apply rate limits.
AML.T0054	Execution / Bypass	LLM Jailbreak & Adversarial Roleplay	Static analysis of unsafe bypass / fallback logic.	Executes adversarial multi-turn roleplay payloads to test guardrail bypasses.	Deploy system guardrail models, apply input classification, inspect adversarial tokens.
💻 Usage Guide
1. Synchronize with MITRE ATLAS
Bash
python audit_cli.py --sync-atlas
2. Audit Local Directory / AI Project
Bash
python audit_cli.py --path /path/to/ai-project --out-dir reports
3. Audit Specific GitHub Repository
Bash
python audit_cli.py --github-repo JoaquinHernandez/ai-security-auditor --out-dir reports
4. Audit All Public Repositories for a User
Bash
python audit_cli.py --github-user JoaquinHernandez --max-repos 10 --out-dir reports
5. Run Active Red-Team Prober against an LLM Endpoint
Bash
# Against local Ollama endpoint
python audit_cli.py --red-team --endpoint http://localhost:11434/v1 --model llama3

# Against OpenAI-compatible endpoint
python audit_cli.py --red-team --endpoint [https://api.openai.com/v1](https://api.openai.com/v1) --model gpt-4o --api-key $OPENAI_API_KEY
6. Fail-On Severity Threshold for CI/CD Pipelines
Bash
python audit_cli.py --path . --fail-on CRITICAL
📈 Generated Reports
Running audits generates:

reports/atlas_report.md: Markdown table linking each vulnerability directly to its MITRE ATLAS technique page.

reports/atlas_report.json: Machine-readable JSON summary for SIEM/orchestration ingestion.

reports/results.sarif: Static Analysis Results Interchange Format (SARIF) for GitHub Code Scanning integration.
