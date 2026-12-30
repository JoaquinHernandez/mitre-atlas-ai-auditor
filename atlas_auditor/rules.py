"""Static and configuration audit rules mapped 1-to-1 to MITRE ATLAS Technique IDs."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class AtlasRule:
    rule_id: str
    atlas_id: str
    tactic: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    pattern: re.Pattern[str]
    file_globs: tuple[str, ...]
    remediation: str


ATLAS_RULES: list[AtlasRule] = [
    AtlasRule(
        rule_id="ATLAS-001",
        atlas_id="AML.T0051",
        tactic="Initial Access / Execution",
        title="Unsanitized User Input Concatenated into LLM System/User Prompt",
        severity="HIGH",
        pattern=re.compile(
            r'(system_prompt|prompt|messages)\s*[\+\=].*(f["\'].*\{.*user|request\.(json|args|form|body)|input\()',
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts", ".jsx", ".tsx"),
        remediation="Enforce strict instruction hierarchy, separate system/user roles, validate inputs, and apply prompt-injection guardrails.",
    ),
    AtlasRule(
        rule_id="ATLAS-002",
        atlas_id="AML.T0010",
        tactic="Initial Access (Supply Chain)",
        title="Unsafe Model Deserialization (torch.load / pickle / trust_remote_code)",
        severity="CRITICAL",
        pattern=re.compile(
            r"(torch\.load\s*\([^)]*(?!weights_only\s*=\s*True)|pickle\.loads?\(|joblib\.load\(|trust_remote_code\s*=\s*True)",
            re.IGNORECASE,
        ),
        file_globs=(".py",),
        remediation="Use SafeTensors format, set weights_only=True in torch.load(), and disable trust_remote_code=True on untrusted Hugging Face models.",
    ),
    AtlasRule(
        rule_id="ATLAS-003",
        atlas_id="AML.T0053",
        tactic="Execution (AI Agent Tool Invocation)",
        title="AI Agent Tool Executing Arbitrary Shell/Code (subprocess/eval/exec)",
        severity="CRITICAL",
        pattern=re.compile(
            r"(subprocess\.(run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\(|eval\(|exec\()",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Sandbox AI agent tools in isolated containers, use allowlisted commands without shell=True, and require human-in-the-loop approval.",
    ),
    AtlasRule(
        rule_id="ATLAS-004",
        atlas_id="AML.T0055",
        tactic="Credential Access",
        title="Hardcoded AI Provider API Key or Agent Token",
        severity="CRITICAL",
        pattern=re.compile(
            r"(sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|xai-[A-Za-z0-9]{20,}|OPENAI_API_KEY\s*=\s*['\"][^'\"]+['\"])"
        ),
        file_globs=(".py", ".js", ".ts", ".env", ".yaml", ".yml", ".json", ".sh"),
        remediation="Rotate exposed keys immediately, load secrets via vault/environment variables, and enable secret scanning in CI.",
    ),
    AtlasRule(
        rule_id="ATLAS-005",
        atlas_id="AML.T0040",
        tactic="AI Model Access",
        title="Publicly Exposed Local AI Inference Server (0.0.0.0 Binding)",
        severity="HIGH",
        pattern=re.compile(
            r"(OLLAMA_HOST\s*=\s*['\"]?0\.0\.0\.0|--host\s+0\.0\.0\.0.*(vllm|ollama|gradio)|share\s*=\s*True)",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".sh", ".yaml", ".yml", "Dockerfile", ".env"),
        remediation="Bind inference servers to 127.0.0.1 and place them behind an authenticated reverse proxy (Nginx/TLS/JWT/Zero Trust).",
    ),
    AtlasRule(
        rule_id="ATLAS-006",
        atlas_id="AML.T0020",
        tactic="Persistence / ML Attack Staging (RAG & Data Poisoning)",
        title="Unverified External Data Ingested Directly into Vector Store / RAG",
        severity="MEDIUM",
        pattern=re.compile(
            r"(add_documents|upsert|from_documents|ingest)\s*\([^)]*(url|scrape|web|user_upload|raw_text)",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Validate provenance, strip hidden Unicode/HTML instructions, and enforce access control metadata before indexing into RAG.",
    ),
    AtlasRule(
        rule_id="ATLAS-007",
        atlas_id="AML.T0029",
        tactic="Impact (Denial of AI Service / Cost Harvesting)",
        title="LLM API Call Without Explicit max_tokens or Timeout Guard",
        severity="MEDIUM",
        pattern=re.compile(
            r"(chat\.completions\.create|messages\.create|generate_content)\s*\((?![^)]*(max_tokens|max_output_tokens|timeout))",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Set strict max_tokens, request timeouts, and per-user rate limits to prevent token-exhaustion and cost-harvesting attacks.",
    ),
]
