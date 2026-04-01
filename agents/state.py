"""
Shared agent state for the AI Cyber Defense multi-agent system.
"""

from typing import TypedDict, Any


class AgentState(TypedDict):
    """State passed between all agents in the pipeline."""
    raw_logs: list[dict]           # Raw ingested log events
    validated_logs: list[dict]     # Cleaned and validated logs
    anomalies: list[dict]          # Detected anomalies
    classified_threats: list[dict] # Risk-classified threats
    incident_report: str           # Final markdown report
    needs_report: bool             # Whether a report should be generated
    agent_trace: list[str]         # Reasoning trace across agents
    confidence_scores: dict[str, float]  # Per-agent confidence
