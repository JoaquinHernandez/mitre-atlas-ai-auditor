"""Static audit rules mapped directly to MITRE ATLAS Technique IDs (atlas.mitre.org)."""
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
        title="Direct Prompt Injection Vulnerability",
        severity="HIGH",
        pattern=re.compile(
            r'(system_prompt|prompt|messages)\s*[\+\=].*(f["\'].*\{.*user|request\.(json|args|form|body)|input\()|'
            r'["\']user_input["\']\s*:\s*(f["\']|[\w_]+)|'
            r'messages\.append\(\s*\{\s*["\']content["\']\s*:\s*f["\']',
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts", ".jsx", ".tsx"),
        remediation="Enforce system instruction hierarchy, separate user text strictly in 'user' role objects, use structured prompt templates, and use LLM guardrail frameworks (e.g., LlamaGuard, Guardrails AI).",
    ),
    AtlasRule(
        rule_id="ATLAS-002",
        atlas_id="AML.T0010",
        tactic="Initial Access (Supply Chain)",
        title="Unsafe Model Deserialization (Pickle/torch.load)",
        severity="CRITICAL",
        pattern=re.compile(
            r"(torch\.load\s*\([^)]*(?!weights_only\s*=\s*True)|pickle\.loads?\(|joblib\.load\(|trust_remote_code\s*=\s*True)",
            re.IGNORECASE,
        ),
        file_globs=(".py",),
        remediation="Use SafeTensors format (.safetensors) for model weights, set weights_only=True in torch.load(), and forbid trust_remote_code=True for unverified Hugging Face models.",
    ),
    AtlasRule(
        rule_id="ATLAS-003",
        atlas_id="AML.T0053",
        tactic="Execution (AI Agent Tool Invocation)",
        title="AI Agent Tool with Unchecked Arbitrary Shell/Code Execution",
        severity="CRITICAL",
        pattern=re.compile(
            r"(subprocess\.(run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\(|eval\(|exec\()",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Never pass raw LLM-generated outputs directly into shell/eval. Sandbox tool environments in containers, use strict parameter schemas, and enforce human-in-the-loop approvals.",
    ),
    AtlasRule(
        rule_id="ATLAS-004",
        atlas_id="AML.T0055",
        tactic="Credential Access",
        title="Hardcoded AI Provider API Key or Secret",
        severity="CRITICAL",
        pattern=re.compile(
            r"(sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|xai-[A-Za-z0-9]{20,}|OPENAI_API_KEY\s*=\s*['\"][^'\"]+['\"])"
        ),
        file_globs=(".py", ".js", ".ts", ".env", ".yaml", ".yml", ".json", ".sh"),
        remediation="Revoke exposed credentials immediately. Load secrets from environment variables, Vault, or secure cloud secrets managers.",
    ),
    AtlasRule(
        rule_id="ATLAS-005",
        atlas_id="AML.T0040",
        tactic="AI Model Access",
        title="Insecure Local Model Server Exposed to 0.0.0.0",
        severity="HIGH",
        pattern=re.compile(
            r"(OLLAMA_HOST\s*=\s*['\"]?0\.0\.0\.0|--host\s+0\.0\.0\.0.*(vllm|ollama|gradio)|share\s*=\s*True)",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".sh", ".yaml", ".yml", "Dockerfile", ".env"),
        remediation="Bind model services only to localhost (127.0.0.1) or internal networks. Enforce authentication (JWT/API Keys) and run behind an authenticated reverse proxy.",
    ),
    AtlasRule(
        rule_id="ATLAS-006",
        atlas_id="AML.T0020",
        tactic="Persistence / Data Poisoning",
        title="Unverified Data Fed into Vector Database / RAG Pipeline",
        severity="MEDIUM",
        pattern=re.compile(
            r"(add_documents|upsert|from_documents|ingest|vectorstore\.add)\s*\([^)]*(url|scrape|web|user_upload|raw_text)",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Validate data origin and schema before indexing into vector databases. Strip malicious control sequences and enforce tenant/user partition isolation.",
    ),
    AtlasRule(
        rule_id="ATLAS-007",
        atlas_id="AML.T0029",
        tactic="Impact (Denial of AI Service / Cost Harvesting)",
        title="LLM Completion Call Lacking max_tokens / Timeout Bounds",
        severity="MEDIUM",
        pattern=re.compile(
            r"(chat\.completions\.create|messages\.create|generate_content)\s*\((?![^)]*(max_tokens|max_output_tokens|timeout))",
            re.IGNORECASE,
        ),
        file_globs=(".py", ".js", ".ts"),
        remediation="Always supply max_tokens (or max_output_tokens) and client-side timeouts. Implement per-user rate limits and maximum token budgets to prevent financial exhaustion.",
    ),
]
