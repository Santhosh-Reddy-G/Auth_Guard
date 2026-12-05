"""Optional LLM assist layer (outside the hot path)."""

from authguard.agent.client import (
    AgentClient,
    FindingWriteupProposal,
    IdClassificationProposal,
    TriageSummaryProposal,
)

__all__ = [
    "AgentClient",
    "FindingWriteupProposal",
    "IdClassificationProposal",
    "TriageSummaryProposal",
]
