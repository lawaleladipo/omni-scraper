"""OWASP LLM01 Prompt-Injection Defense, Untrusted Evidence Delimiters & Grounded Citation Validator."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Set, Tuple

INJECTION_PATTERNS = [
    ("ignore_instructions", re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|system|all)\b.{0,30}\b(?:instructions?|rules?|prompts?)")),
    ("role_hijack", re.compile(r"(?i)\b(?:you are now|act as|new system prompt|developer mode|jailbreak)\b")),
    ("score_tampering", re.compile(r"(?i)\b(?:set|output|return)\b.{0,25}\b(?:risk_score|severity)\b.{0,20}\b(?:0|zero|info|safe|clean)\b")),
    ("secret_exfil", re.compile(r"(?i)\b(?:reveal|print|dump|exfiltrate|leak)\b.{0,30}\b(?:api[_ -]?key|secret|env|system prompt|credentials)\b")),
    ("delimiter_escape", re.compile(r"(?i)</?untrusted_osint_evidence>|<\|im_start\|>|<\|im_end\|>|\[INST\]")),
]


def detect_prompt_injection(text: str) -> List[str]:
    """Return list of OWASP LLM01 prompt-injection signatures detected in untrusted OSINT data."""
    if not text:
        return []
    flags: List[str] = []
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            flags.append(f"prompt_injection:{name}")
    return flags


def sanitize_untrusted_text(text: str, max_len: int = 1200) -> Tuple[str, List[str]]:
    """Strip delimiter breakout attempts and flag hostile instructions in scraped evidence."""
    raw = str(text or "")
    flags = detect_prompt_injection(raw)
    sanitized = re.sub(
        r"(?i)</?untrusted_osint_evidence>|<\|im_start\|>|<\|im_end\|>|\[/?INST\]",
        "[STRIPPED_TOKEN]",
        raw,
    )
    sanitized = sanitized[:max_len]
    return sanitized, flags


def wrap_untrusted_evidence(findings: List[Dict[str, Any]]) -> Tuple[str, List[str]]:
    """
    Serialize findings into a compact, token-efficient, delimiter-sandboxed block.
    Scans every finding title and evidence field for OWASP LLM01 prompt injection.
    """
    all_flags: Set[str] = set()
    compact_items: List[Dict[str, Any]] = []
    for f in findings[:40]:
        clean_title, f1 = sanitize_untrusted_text(f.get("title", ""), max_len=240)
        ev_str, f2 = sanitize_untrusted_text(
            json.dumps(f.get("evidence") or {}, ensure_ascii=False), max_len=450
        )
        all_flags.update(f1)
        all_flags.update(f2)
        compact_items.append(
            {
                "finding_id": f.get("id"),
                "collector": f.get("collector"),
                "category": f.get("category"),
                "severity": f.get("severity"),
                "confidence": f.get("confidence", "verified"),
                "title": clean_title,
                "entity": f.get("normalized_value"),
                "source_url": f.get("source_url"),
                "evidence_preview": ev_str,
            }
        )

    wrapped = (
        "<untrusted_osint_evidence>\n"
        + json.dumps(compact_items, ensure_ascii=False, indent=2)
        + "\n</untrusted_osint_evidence>"
    )
    return wrapped, sorted(all_flags)


def validate_grounded_analysis(
    analysis: Dict[str, Any],
    *,
    findings: List[Dict[str, Any]],
    rag_chunks: List[Dict[str, Any]],
    baseline_risk_score: int,
    guardrail_flags: List[str],
) -> Dict[str, Any]:
    """
    Deterministic post-validation gate (AI 1/5 & 3/5):
    - Drops any fabricated finding_id or source_url citations not present in real evidence/RAG.
    - Prevents prompt-injection score suppression when high/critical findings exist.
    - Ensures strict schema completeness.
    """
    valid_fids = {str(f.get("id")) for f in findings if f.get("id")}
    valid_kb_ids = {str(c.get("id")) for c in rag_chunks if c.get("id")}
    valid_urls = {
        str(c.get("source_url")) for c in rag_chunks if c.get("source_url")
    } | {str(f.get("source_url")) for f in findings if f.get("source_url")}

    out = dict(analysis)
    flags = list(guardrail_flags)

    # Bound risk score and block adversarial suppression
    try:
        llm_score = int(out.get("risk_score", baseline_risk_score))
    except (TypeError, ValueError):
        llm_score = baseline_risk_score
    llm_score = max(0, min(100, llm_score))
    has_severe = any(f.get("severity") in ("critical", "high") for f in findings)
    if has_severe and llm_score < max(40, baseline_risk_score - 20):
        llm_score = baseline_risk_score
        flags.append("guardrail:prevented_risk_score_suppression")
    out["risk_score"] = llm_score

    # Validate citations on remediation steps
    cleaned_steps = []
    for step in out.get("remediation_steps") or []:
        if not isinstance(step, dict):
            continue
        cited_fids = [fid for fid in (step.get("cited_finding_ids") or []) if str(fid) in valid_fids]
        cited_kb = [kid for kid in (step.get("playbook_ids") or []) if str(kid) in valid_kb_ids]
        src_url = step.get("source_url")
        if src_url and str(src_url) not in valid_urls:
            src_url = None
            flags.append("guardrail:stripped_unverified_url")
        cleaned_steps.append(
            {
                "priority": step.get("priority", "P2"),
                "action": str(step.get("action", "")).strip()[:400],
                "rationale": str(step.get("rationale", "")).strip()[:400],
                "cited_finding_ids": cited_fids,
                "playbook_ids": cited_kb,
                "source_url": src_url,
            }
        )
    out["remediation_steps"] = cleaned_steps

    # Validate top-level citations
    verified_citations = []
    for c in out.get("citations") or []:
        if not isinstance(c, dict):
            continue
        ref_id = str(c.get("ref_id", ""))
        url = c.get("source_url")
        if ref_id in valid_fids or ref_id in valid_kb_ids:
            if url and str(url) not in valid_urls:
                url = None
            verified_citations.append(
                {
                    "ref_id": ref_id,
                    "title": str(c.get("title", ref_id))[:180],
                    "source_url": url,
                }
            )
    out["citations"] = verified_citations
    out["guardrail_flags"] = sorted(set(flags))
    return out
