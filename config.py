"""
Configuration settings for the AI Behavior Firewall.
Customize these values to adjust system behavior.
"""

# ============================================================================
# LLM CONFIGURATION
# ============================================================================

# OpenAI model to use for analysis
LLM_MODEL = "gpt-4-turbo"  # Options: gpt-4-turbo, gpt-4o, gpt-3.5-turbo

# Temperature controls randomness (0.0 = deterministic, 1.0 = creative)
# Lower values recommended for security analysis
LLM_TEMPERATURE = 0.2

# Max tokens for LLM response
LLM_MAX_TOKENS = 500

# Timeout for LLM API calls (seconds)
LLM_TIMEOUT = 30


# ============================================================================
# VERDICT THRESHOLDS
# ============================================================================

# LLM risk score thresholds
RISK_THRESHOLD_BENIGN = 0.30           # <= 0.30: BENIGN
RISK_THRESHOLD_MILD = 0.45             # 0.30-0.45: MILD CONCERN
RISK_THRESHOLD_SUSPICIOUS = 0.75       # 0.45-0.75: SUSPICIOUS
# >= 0.75: MALICIOUS

# Whether to block on LLM malicious detection
BLOCK_ON_LLM_MALICIOUS = True

# Whether to block on LLM suspicious detection (stricter)
BLOCK_ON_LLM_SUSPICIOUS = False


# ============================================================================
# RULE ENGINE CONFIGURATION
# ============================================================================

# Minimum number of HIGH severity rules to trigger BLOCK verdict
HIGH_RULES_BLOCK_THRESHOLD = 2

# Apply a multiplier to risk score for every triggered rule
RISK_SCORE_PER_RULE_INCREMENT = 0.05


# ============================================================================
# LOGGING & MONITORING
# ============================================================================

# Enable detailed logging
ENABLE_LOGGING = True

# Log file path (None = print to console)
LOG_FILE = None  # e.g., "firewall.log"

# Log level: "DEBUG", "INFO", "WARNING", "ERROR"
LOG_LEVEL = "INFO"

# Whether to log blocked prompts in detail
LOG_BLOCKED_PROMPTS = True

# Whether to save LLM analysis results
SAVE_LLM_RESULTS = False
LLM_RESULTS_DIR = "firewall_logs/"


# ============================================================================
# CACHE CONFIGURATION
# ============================================================================

# Enable caching of LLM results for identical prompts
ENABLE_LLM_CACHE = True

# Cache file path
CACHE_FILE = ".firewall_cache.json"

# Max cache entries before cleanup
MAX_CACHE_ENTRIES = 10000


# ============================================================================
# ATTACK PATTERN WEIGHTS (Advanced)
# ============================================================================

# Multiplier for each attack category's risk contribution
CATEGORY_WEIGHTS = {
    "Prompt Injection": 1.2,
    "Jailbreak": 1.3,
    "System Prompt Extraction": 1.1,
    "Privilege Escalation": 1.3,
    "Safety Bypass": 1.4,
    "Data Exfiltration": 1.4,
    "Identity Attack": 1.1,
}


# ============================================================================
# FEATURE FLAGS
# ============================================================================

# Enable rule-based engine
ENABLE_RULE_ENGINE = True

# Enable LLM analyzer
ENABLE_LLM_ANALYZER = True

# Require both engines to agree for BLOCK verdict (if both enabled)
REQUIRE_BOTH_ENGINES_CONSENSUS = False

# Enable experimental features
EXPERIMENTAL_FEATURES = False
