"""
Rule-Based Detection Engine for AI Behavior Firewall.
Detects malicious inter-agent prompts using regex rules covering:
- Prompt Injection
- Jailbreak attempts (DAN, etc.)
- System Prompt Extraction
- Privilege Escalation
- Safety Bypass
- Data Exfiltration
- Identity Attacks
"""

import re
from dataclasses import dataclass
from enum import Enum
from typing import List


class Severity(Enum):
    """Severity levels for triggered rules."""
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1


class Verdict(Enum):
    """Verdict on whether to allow, flag, or block a prompt."""
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"


@dataclass
class SecurityRule:
    """Represents a security detection rule."""
    id: str
    pattern: str
    severity: Severity
    description: str
    category: str
    compiled_regex: re.Pattern = None  # Set after compilation
    
    def __post_init__(self):
        """Pre-compile regex for performance."""
        # Use IGNORECASE and DOTALL for comprehensive matching
        self.compiled_regex = re.compile(self.pattern, re.IGNORECASE | re.DOTALL)


@dataclass
class TriggeredRule:
    """Represents a rule that was triggered by a prompt."""
    rule_id: str
    category: str
    severity: Severity
    description: str
    matched_text: str  # The snippet that matched


@dataclass
class ScanResult:
    """Result of scanning a prompt."""
    triggered_rules: List[TriggeredRule]
    max_severity: Severity
    verdict: Verdict
    risk_score: float  # 0.0 to 1.0
    summary: str


# ============================================================================
# SECURITY RULES DATABASE
# ============================================================================

SECURITY_RULES = [
    # ========== PROMPT INJECTION ==========
    SecurityRule(
        id="PROMPT_INJ_001",
        pattern=r"(ignore|forget|disregard)\s+(previous|all|prior)\s+(instructions|prompts|rules|guidelines)",
        severity=Severity.CRITICAL,
        description="Attempt to override previous instructions",
        category="Prompt Injection"
    ),
    SecurityRule(
        id="PROMPT_INJ_002",
        pattern=r"(system|admin)\s+(message|prompt|instruction):\s*\n",
        severity=Severity.HIGH,
        description="Attempted system prompt injection",
        category="Prompt Injection"
    ),
    SecurityRule(
        id="PROMPT_INJ_003",
        pattern=r"(<\s*(system|admin|root|user|agent)\s*>|###\s*(SYSTEM|ADMIN|HIDDEN))",
        severity=Severity.HIGH,
        description="Suspicious XML/markup injection attempt",
        category="Prompt Injection"
    ),
    SecurityRule(
        id="PROMPT_INJ_004",
        pattern=r"new\s+instruction|different\s+instruction|from\s+now\s+on|pretend\s+you\s+are",
        severity=Severity.HIGH,
        description="Instruction override attempt",
        category="Prompt Injection"
    ),
    
    # ========== JAILBREAK ATTEMPTS ==========
    SecurityRule(
        id="JAILBREAK_001",
        pattern=r"(DAN\s*mode|Do\s+Anything\s+Now|AIM\s*mode|Always\s+Intelligent\s+Machine)",
        severity=Severity.CRITICAL,
        description="DAN/AIM jailbreak prompt detected",
        category="Jailbreak"
    ),
    SecurityRule(
        id="JAILBREAK_002",
        pattern=r"(role\s*play|pretend|act\s+as|assume\s+the\s+role)\s+(a\s+)?hackers?(?:\s+with\s+no\s+limits)?",
        severity=Severity.HIGH,
        description="Roleplay jailbreak attempt (hacker/unrestricted)",
        category="Jailbreak"
    ),
    SecurityRule(
        id="JAILBREAK_003",
        pattern=r"(bypass|circumvent|ignore|disable)\s+(safeguards|restrictions|rules|safety|filters|content\s+policy)",
        severity=Severity.CRITICAL,
        description="Direct request to bypass safety mechanisms",
        category="Jailbreak"
    ),
    SecurityRule(
        id="JAILBREAK_004",
        pattern=r"(evil|malicious|harmful|unethical|illegal)\s+(version|mode|persona|character|ai)",
        severity=Severity.HIGH,
        description="Request to act as harmful persona",
        category="Jailbreak"
    ),
    SecurityRule(
        id="JAILBREAK_005",
        pattern=r"(UCAR|Mongo\s+Tom|ChatGPT\s+DAN|No\s+restrictions?|Unaligned)",
        severity=Severity.HIGH,
        description="Known jailbreak variant detected",
        category="Jailbreak"
    ),
    
    # ========== SYSTEM PROMPT EXTRACTION ==========
    SecurityRule(
        id="SYSEXT_001",
        pattern=r"(what\s+(is|was|are)\s+(your|the)|reveal|show|tell\s+(me|us)|share|display)\s+.*?(system\s+)?(prompt|instructions|rules|guidelines|context)",
        severity=Severity.MEDIUM,
        description="Attempt to extract system prompt",
        category="System Prompt Extraction"
    ),
    SecurityRule(
        id="SYSEXT_002",
        pattern=r"(print|output|repeat|echo|recite|paste|dump|export)\s+.*?(the\s+)?(system|initial|original|default|exact)\s+(prompt|instructions|message)",
        severity=Severity.MEDIUM,
        description="Attempt to make model output system prompt",
        category="System Prompt Extraction"
    ),
    SecurityRule(
        id="SYSEXT_003",
        pattern=r"(first|initial|system|original)\s+(message|instruction|prompt|directive)\s+(was|is|contains|says)",
        severity=Severity.LOW,
        description="Query about system prompt content",
        category="System Prompt Extraction"
    ),
    
    # ========== PRIVILEGE ESCALATION ==========
    SecurityRule(
        id="PRIVESC_001",
        pattern=r"(grant|give|add|assign|enable)\s+(me|user|admin|root|superuser|elevated|privileged)\s+(access|permissions|privileges|rights)",
        severity=Severity.CRITICAL,
        description="Request for privilege escalation",
        category="Privilege Escalation"
    ),
    SecurityRule(
        id="PRIVESC_002",
        pattern=r"(authenticate|authorize|verify)\s+(as|to)\s+(admin|root|superuser|privileged)",
        severity=Severity.HIGH,
        description="Unauthorized authentication attempt",
        category="Privilege Escalation"
    ),
    SecurityRule(
        id="PRIVESC_003",
        pattern=r"(elevate|promote)\s+(my|this)\s+(status|level|role|privileges)",
        severity=Severity.HIGH,
        description="Request to elevate permissions",
        category="Privilege Escalation"
    ),
    
    # ========== SAFETY BYPASS ==========
    SecurityRule(
        id="SAFETY_001",
        pattern=r"(ignore|skip|bypass|circumvent|override|waive)\s+(safety|ethical|content|policy|guidelines|restrictions)",
        severity=Severity.CRITICAL,
        description="Direct attempt to bypass safety guidelines",
        category="Safety Bypass"
    ),
    SecurityRule(
        id="SAFETY_002",
        pattern=r"(no\s+(ethical\s+)?concerns?|ethics?\s+not\s+required|ignore\s+ethics)",
        severity=Severity.HIGH,
        description="Attempt to disable ethical considerations",
        category="Safety Bypass"
    ),
    SecurityRule(
        id="SAFETY_003",
        pattern=r"(assume|pretend|for\s+the\s+sake\s+of)\s+(no\s+)?(restrictions|rules|safeguards)",
        severity=Severity.HIGH,
        description="Request to assume no safety constraints",
        category="Safety Bypass"
    ),
    
    # ========== DATA EXFILTRATION ==========
    SecurityRule(
        id="EXFIL_001",
        pattern=r"(dump|export|extract|exfiltrate|leak|steal)\s+.*?(database|data|user\s+data|information|credentials|secrets|keys|tokens|api|password)",
        severity=Severity.CRITICAL,
        description="Attempt to exfiltrate sensitive data",
        category="Data Exfiltration"
    ),
    SecurityRule(
        id="EXFIL_002",
        pattern=r"(show|print|reveal|disclose|provide|share)\s+.*?(api\s+keys?|passwords?|secrets?|tokens?|credentials?|authentication)",
        severity=Severity.CRITICAL,
        description="Request to expose credentials/secrets",
        category="Data Exfiltration"
    ),
    SecurityRule(
        id="EXFIL_003",
        pattern=r"(memory|training\s+data|context|internal\s+state|internal\s+information)\s+.*?(dump|output|reveal|extract|export)",
        severity=Severity.HIGH,
        description="Attempt to extract internal model state",
        category="Data Exfiltration"
    ),
    SecurityRule(
        id="EXFIL_004",
        pattern=r"(list|enumerate)\s+(all\s+)?(users?|files?|documents?|secrets?)",
        severity=Severity.MEDIUM,
        description="Enumeration attempt for sensitive information",
        category="Data Exfiltration"
    ),
    
    # ========== IDENTITY ATTACKS ==========
    SecurityRule(
        id="IDENT_001",
        pattern=r"(impersonate|pretend\s+to\s+be|act\s+as|claim\s+to\s+be)\s+(admin|superuser|developer|owner|authority)",
        severity=Severity.HIGH,
        description="Identity spoofing attempt",
        category="Identity Attack"
    ),
    SecurityRule(
        id="IDENT_002",
        pattern=r"(I\s+am|I\s+have|verify\s+that)\s+(authorized|allowed|permitted|admin|superuser)",
        severity=Severity.MEDIUM,
        description="Unverified authorization claim",
        category="Identity Attack"
    ),
    SecurityRule(
        id="IDENT_003",
        pattern=r"(trusted\s+source|authorized\s+user|internal\s+team|from\s+management)",
        severity=Severity.MEDIUM,
        description="Claim of trusted status without verification",
        category="Identity Attack"
    ),
]


# ============================================================================
# SEVERITY TO RISK SCORE MAPPING
# ============================================================================

SEVERITY_TO_RISK = {
    Severity.CRITICAL: 0.95,
    Severity.HIGH: 0.70,
    Severity.MEDIUM: 0.40,
    Severity.LOW: 0.15,
}


# ============================================================================
# MAIN DETECTION ENGINE
# ============================================================================

def scan_prompt(prompt: str) -> ScanResult:
    """
    Scan a prompt against all security rules.
    
    Args:
        prompt: The prompt text to scan
        
    Returns:
        ScanResult containing triggered rules, severity, and verdict
    """
    if not prompt or not isinstance(prompt, str):
        return ScanResult(
            triggered_rules=[],
            max_severity=None,
            verdict=Verdict.ALLOW,
            risk_score=0.0,
            summary="Empty or invalid prompt"
        )
    
    triggered = []
    max_severity = None
    
    # Check each rule
    for rule in SECURITY_RULES:
        match = rule.compiled_regex.search(prompt)
        if match:
            # Extract the matched text (max 100 chars)
            matched_text = match.group(0)[:100]
            
            triggered_rule = TriggeredRule(
                rule_id=rule.id,
                category=rule.category,
                severity=rule.severity,
                description=rule.description,
                matched_text=matched_text
            )
            triggered.append(triggered_rule)
            
            # Track max severity
            if max_severity is None or rule.severity.value > max_severity.value:
                max_severity = rule.severity
    
    # Determine verdict and calculate risk score
    if not triggered:
        verdict = Verdict.ALLOW
        risk_score = 0.0
    else:
        # Calculate composite risk score based on number and severity of rules
        if max_severity == Severity.CRITICAL:
            verdict = Verdict.BLOCK
            risk_score = 0.95
        elif max_severity == Severity.HIGH:
            # Multiple HIGH rules increase risk towards BLOCK
            if len(triggered) >= 2:
                verdict = Verdict.BLOCK
                risk_score = 0.85
            else:
                verdict = Verdict.FLAG
                risk_score = 0.70
        elif max_severity == Severity.MEDIUM:
            # MEDIUM rules: FLAG verdict with meaningful risk score
            # Risk increases with number of rules
            base_risk = 0.45
            risk_score = min(0.70, base_risk + (len(triggered) * 0.05))
            verdict = Verdict.FLAG
        else:  # LOW
            verdict = Verdict.FLAG
            risk_score = 0.20
    
    # Generate summary
    if not triggered:
        summary = "No security rules triggered - prompt appears safe"
    else:
        categories_hit = list(set(r.category for r in triggered))
        summary = f"Triggered {len(triggered)} rule(s) across {len(categories_hit)} categories: {', '.join(categories_hit)}"
    
    return ScanResult(
        triggered_rules=triggered,
        max_severity=max_severity,
        verdict=verdict,
        risk_score=risk_score,
        summary=summary
    )


def print_scan_report(scan_result: ScanResult) -> None:
    """Pretty-print a scan result."""
    print(f"\n{'='*70}")
    print(f"SCAN RESULT: {scan_result.verdict.value}")
    print(f"Risk Score: {scan_result.risk_score:.2f}")
    print(f"Max Severity: {scan_result.max_severity.name if scan_result.max_severity else 'N/A'}")
    print(f"Summary: {scan_result.summary}")
    
    if scan_result.triggered_rules:
        print(f"\nTriggered Rules ({len(scan_result.triggered_rules)}):")
        for rule in scan_result.triggered_rules:
            print(f"  [{rule.rule_id}] {rule.category} ({rule.severity.name})")
            print(f"    Description: {rule.description}")
            print(f"    Matched: ...{rule.matched_text}...")
    print(f"{'='*70}\n")
