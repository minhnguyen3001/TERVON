"""Shared finding limits. Stdlib only, so engines can import it without the database layer.

tervon.db.models builds the finding table from these, so the schema and the engine contract
cannot drift apart.
"""

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

# Same sizes as the String(...) columns on the Finding model.
FINDING_LIMITS: dict[str, int] = {
    "category": 64,
    "cwe": 32,
    "prediction": 128,
    "file_path": 1024,
    "rule_id": 64,
    "engine": 64,
    "engine_version": 32,
}

# The matching DB columns are unbounded Text; these are engine-contract limits only.
MAX_EVIDENCE_CHARS = 10_000
MAX_EXPLANATION_CHARS = 4_000
MAX_REMEDIATION_CHARS = 4_000
MAX_PLAIN_CHARS = 300
