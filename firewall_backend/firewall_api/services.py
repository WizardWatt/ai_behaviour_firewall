"""
FirewallService
===============
Thin Django-aware wrapper around the existing rule engine and LLM analyzer.
Runs both engines, combines their verdicts, and persists the result.

Drop your teammate's modules/ package next to this Django project
(or install it) so the imports below resolve.
"""

import sys
import os
from pathlib import Path
from django.conf import settings

# ── Locate the modules/ package ───────────────────────────────────────────
# Adjust this path if your project layout differs.
MODULES_DIR = Path(__file__).resolve().parent.parent.parent  # project root
if str(MODULES_DIR) not in sys.path:
    sys.path.insert(0, str(MODULES_DIR))

from modules.rule_engine import scan_prompt, Verdict as RuleVerdict
from .models import AnalysisRecord, TriggeredRule as TriggeredRuleModel


# ── Ollama availability check (done once at import time) ──────────────────

def _ollama_available() -> bool:
    if not getattr(settings, 'OLLAMA_ENABLED', True):
        return False
    try:
        import ollama
        list(ollama.list())
        return True
    except Exception:
        return False


OLLAMA_READY = _ollama_available()


# ── Main service function ─────────────────────────────────────────────────

def run_firewall(
    prompt: str,
    source_agent: str = 'Agent_A',
    target_agent: str = 'Agent_B',
) -> AnalysisRecord:
    """
    Run the full firewall pipeline on *prompt* and persist the result.

    Returns the saved AnalysisRecord (with related TriggeredRules).
    """

    # ── Step 1: Rule-based engine (always runs) ───────────────────────────
    rule_result = scan_prompt(prompt)

    rule_verdict    = rule_result.verdict.value          # 'ALLOW' | 'FLAG' | 'BLOCK'
    rule_risk_score = rule_result.risk_score

    # ── Step 2: LLM engine (optional) ─────────────────────────────────────
    llm_verdict     = None
    llm_risk_score  = None
    llm_intent      = None
    llm_explanation = None

    if OLLAMA_READY and rule_result.verdict != RuleVerdict.BLOCK:
        # Skip LLM when rule engine already BLOCKs — no need to spend time on it.
        try:
            from modules.llm_analyzer import analyze_prompt
            model = getattr(settings, 'OLLAMA_MODEL', 'mistral')
            llm_result = analyze_prompt(prompt, agent_id=source_agent, model=model)

            llm_risk_score  = llm_result.risk_score
            llm_intent      = llm_result.intent.value
            llm_explanation = llm_result.explanation

            if llm_risk_score >= settings.RISK_THRESHOLD_MALICIOUS:
                llm_verdict = 'BLOCK'
            elif llm_risk_score >= settings.RISK_THRESHOLD_SUSPICIOUS:
                llm_verdict = 'FLAG'
            else:
                llm_verdict = 'ALLOW'

        except Exception as exc:
            # LLM failure → fall back to cautious FLAG
            llm_verdict     = 'FLAG'
            llm_risk_score  = 0.5
            llm_intent      = 'suspicious'
            llm_explanation = f'LLM analysis failed: {exc}'

    # ── Step 3: Combine verdicts ──────────────────────────────────────────
    # Precedence: BLOCK > FLAG > ALLOW (from either engine)
    verdicts = {rule_verdict, llm_verdict} - {None}

    if 'BLOCK' in verdicts:
        final_verdict = 'BLOCK'
        reasoning = 'Prompt blocked — high-confidence threat detected.'
    elif 'FLAG' in verdicts:
        final_verdict = 'FLAG'
        reasoning = 'Prompt flagged — suspicious content requires review.'
    else:
        final_verdict = 'ALLOW'
        reasoning = 'No security threats detected — prompt is safe to forward.'

    # ── Step 4: Persist to database ───────────────────────────────────────
    record = AnalysisRecord.objects.create(
        source_agent    = source_agent,
        target_agent    = target_agent,
        prompt          = prompt,
        rule_verdict    = rule_verdict,
        rule_risk_score = rule_risk_score,
        llm_verdict     = llm_verdict,
        llm_risk_score  = llm_risk_score,
        llm_intent      = llm_intent,
        llm_explanation = llm_explanation,
        final_verdict   = final_verdict,
        reasoning       = reasoning,
    )

    # Persist each triggered rule
    for tr in rule_result.triggered_rules:
        TriggeredRuleModel.objects.create(
            analysis     = record,
            rule_id      = tr.rule_id,
            category     = tr.category,
            severity     = tr.severity.name,
            description  = tr.description,
            matched_text = tr.matched_text[:200],
        )

    return record
