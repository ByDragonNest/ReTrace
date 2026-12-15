"""ReTrace analysis engine: evidence-gated, deduplicated, claim-verified vulnerability analysis
and reporting. See the module docstrings for the mapping to the specification sections.

Every finding enters through `intake.admit()` (ADR 0002, as amended; ADR 0007). Under the default
`finding_authority = llm` the model decides its own findings' status, severity and CVSS and the
engine's verdict is attached as advice; under `deterministic` the engine decides and the model may
only enrich prose, with every enriched claim verified.
"""
from . import (
               adapter,
               antifp,
               claims,
               cvss,
               dedup,
               evidence_gate,
               grounding,
               llm_safety,
               schema,
               secrets,
               status,
)

__all__ = [
    "status", "schema", "dedup", "evidence_gate", "secrets",
    "antifp", "claims", "llm_safety", "adapter", "cvss",
    "grounding",
]
