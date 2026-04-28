"""
DRF-free serializers using plain dataclasses / dicts.
No djangorestframework dependency required — we use JsonResponse throughout.
"""

from .models import AnalysisRecord, TriggeredRule


def serialize_triggered_rule(rule: TriggeredRule) -> dict:
    return {
        'rule_id':      rule.rule_id,
        'category':     rule.category,
        'severity':     rule.severity,
        'description':  rule.description,
        'matched_text': rule.matched_text,
    }


def serialize_analysis(record: AnalysisRecord) -> dict:
    return {
        'id':             record.pk,
        'source_agent':   record.source_agent,
        'target_agent':   record.target_agent,
        'prompt':         record.prompt,

        # Rule engine
        'rule_verdict':    record.rule_verdict,
        'rule_risk_score': record.rule_risk_score,

        # LLM engine
        'llm_verdict':     record.llm_verdict,
        'llm_risk_score':  record.llm_risk_score,
        'llm_intent':      record.llm_intent,
        'llm_explanation': record.llm_explanation,

        # Final decision
        'final_verdict':   record.final_verdict,
        'reasoning':       record.reasoning,

        'triggered_rules': [
            serialize_triggered_rule(r)
            for r in record.triggered_rules.all()
        ],
        'created_at': record.created_at.isoformat(),
    }
