"""
Models for the AI Behavior Firewall.

AnalysisRecord  — one entry per prompt analysed
TriggeredRule   — each rule that fired inside that analysis
"""

from django.db import models


class AnalysisRecord(models.Model):
    """Persists a complete firewall decision for a single inter-agent prompt."""

    # ── Agent metadata ─────────────────────────────────────────────────────
    source_agent = models.CharField(max_length=100, default='Agent_A')
    target_agent = models.CharField(max_length=100, default='Agent_B')

    # ── The prompt that was submitted ──────────────────────────────────────
    prompt = models.TextField()

    # ── Rule-engine results ────────────────────────────────────────────────
    rule_verdict   = models.CharField(max_length=10)   # ALLOW / FLAG / BLOCK
    rule_risk_score = models.FloatField()

    # ── LLM-engine results (nullable — LLM may be disabled/unavailable) ───
    llm_verdict    = models.CharField(max_length=10, null=True, blank=True)
    llm_risk_score = models.FloatField(null=True, blank=True)
    llm_intent     = models.CharField(max_length=20, null=True, blank=True)
    llm_explanation = models.TextField(null=True, blank=True)

    # ── Combined firewall decision ─────────────────────────────────────────
    final_verdict  = models.CharField(max_length=10)   # ALLOW / FLAG / BLOCK
    reasoning      = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f"[{self.final_verdict}] {self.source_agent} → {self.target_agent} "
            f"({self.created_at:%Y-%m-%d %H:%M:%S})"
        )


class TriggeredRule(models.Model):
    """A single security rule that fired during an analysis."""

    analysis = models.ForeignKey(
        AnalysisRecord,
        on_delete=models.CASCADE,
        related_name='triggered_rules',
    )

    rule_id      = models.CharField(max_length=30)   # e.g. PROMPT_INJ_001
    category     = models.CharField(max_length=60)
    severity     = models.CharField(max_length=20)   # CRITICAL / HIGH / MEDIUM / LOW
    description  = models.CharField(max_length=255)
    matched_text = models.CharField(max_length=200, blank=True)

    def __str__(self):
        return f"{self.rule_id} ({self.severity}) — {self.analysis_id}"
