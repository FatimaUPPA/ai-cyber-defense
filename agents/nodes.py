"""
The four agent nodes of the AI Cyber Defense pipeline:
  1. ingest_agent   – parse and validate raw logs
  2. detect_agent   – find threats and anomalies
  3. classify_agent – assess risk levels
  4. report_agent   – generate the final markdown report
"""

import json
from langchain_ollama import ChatOllama
from langgraph.prebuilt import create_react_agent

from agents.state import AgentState
from tools.detection_tools import pattern_detector, anomaly_detector, threat_lookup


# ── LLM ────────────────────────────────────────────────────────────────────────

def get_llm(model_name: str = "llama3.1:8b") -> ChatOllama:
    return ChatOllama(model=model_name, temperature=0)


# ── 1. INGEST AGENT ────────────────────────────────────────────────────────────

def ingest_agent(state: AgentState, model_name: str = "llama3.1:8b") -> AgentState:
    """Parse raw logs and validate data quality."""
    llm = get_llm(model_name)

    system_prompt = (
        "You are a data ingestion specialist. "
        "Parse and validate security log entries. "
        "Remove duplicates, flag missing fields, and return only valid events."
    )

    raw = state.get("raw_logs", [])
    valid, issues = [], []

    required_fields = {"timestamp", "event_type", "ip"}
    for entry in raw:
        missing = required_fields - entry.keys()
        if missing:
            issues.append(f"Entry missing {missing}: {entry}")
        else:
            valid.append(entry)

    trace = state.get("agent_trace", [])
    trace.append(
        f"[Ingest] Processed {len(raw)} events → {len(valid)} valid, {len(issues)} dropped."
    )

    scores = state.get("confidence_scores", {})
    scores["ingest"] = round(len(valid) / max(len(raw), 1), 2)

    return {
        **state,
        "validated_logs": valid,
        "agent_trace": trace,
        "confidence_scores": scores,
    }


# ── 2. DETECT AGENT ────────────────────────────────────────────────────────────

def detect_agent(state: AgentState, model_name: str = "llama3.1:8b") -> AgentState:
    """Detect threats and anomalies in validated logs."""
    logs = state.get("validated_logs", [])

    # Run tools directly (deterministic layer)
    patterns_result  = pattern_detector.invoke({"events": logs})
    anomalies_result = anomaly_detector.invoke({"events": logs})

    # Merge patterns into anomalies list
    all_anomalies = anomalies_result.get("anomalies", [])
    for p in patterns_result.get("patterns", []):
        all_anomalies.append({**p, "severity": "high" if p.get("confidence", 0) > 0.8 else "medium"})

    needs_report = len(all_anomalies) > 0

    trace = state.get("agent_trace", [])
    trace.append(
        f"[Detect] Found {len(all_anomalies)} anomalies/patterns. "
        f"Needs report: {needs_report}."
    )

    scores = state.get("confidence_scores", {})
    if all_anomalies:
        avg_conf = sum(a.get("confidence", 0.7) for a in all_anomalies) / len(all_anomalies)
        scores["detect"] = round(avg_conf, 2)
    else:
        scores["detect"] = 1.0

    return {
        **state,
        "anomalies": all_anomalies,
        "needs_report": needs_report,
        "agent_trace": trace,
        "confidence_scores": scores,
    }


# ── 3. CLASSIFY AGENT ──────────────────────────────────────────────────────────

def classify_agent(state: AgentState, model_name: str = "llama3.1:8b") -> AgentState:
    """Assess risk levels and enrich anomalies with MITRE context."""
    anomalies = state.get("anomalies", [])

    classified = []
    for anomaly in anomalies:
        atype = anomaly.get("type", "unknown")
        threat_info = threat_lookup.invoke({"anomaly_type": atype})

        risk = threat_info.get("risk_score", 30)
        severity = (
            "critical" if risk >= 90
            else "high"   if risk >= 70
            else "medium" if risk >= 50
            else "low"
        )

        classified.append({
            **anomaly,
            "risk_score": risk,
            "severity": severity,
            "mitre_id": threat_info.get("mitre", "N/A"),
            "mitre_category": threat_info.get("category", "Unknown"),
        })

    # Sort by risk score descending
    classified.sort(key=lambda x: x.get("risk_score", 0), reverse=True)

    needs_report = len(classified) > 0

    trace = state.get("agent_trace", [])
    trace.append(
        f"[Classify] Classified {len(classified)} threats. "
        f"Critical: {sum(1 for c in classified if c['severity']=='critical')}, "
        f"High: {sum(1 for c in classified if c['severity']=='high')}."
    )

    scores = state.get("confidence_scores", {})
    scores["classify"] = 0.92

    return {
        **state,
        "classified_threats": classified,
        "needs_report": needs_report,
        "agent_trace": trace,
        "confidence_scores": scores,
    }


# ── 4. REPORT AGENT ────────────────────────────────────────────────────────────

def report_agent(state: AgentState, model_name: str = "llama3.1:8b") -> AgentState:
    """Generate a structured markdown incident report using the LLM."""
    llm = get_llm(model_name)

    threats = state.get("classified_threats", [])
    logs    = state.get("validated_logs", [])
    trace   = state.get("agent_trace", [])

    # Group by severity
    groups: dict[str, list] = {"critical": [], "high": [], "medium": [], "low": []}
    for t in threats:
        groups.setdefault(t.get("severity", "low"), []).append(t)

    prompt = f"""You are a security analyst. Write a concise markdown incident report based on the findings below.

FINDINGS:
{json.dumps(threats, indent=2)}

SUMMARY STATS:
- Total events analysed: {len(logs)}
- Critical threats: {len(groups['critical'])}
- High threats: {len(groups['high'])}
- Medium threats: {len(groups['medium'])}
- Low threats: {len(groups['low'])}

Structure the report as:
1. Executive Summary
2. Critical Findings (with MITRE ATT&CK IDs)
3. High & Medium Findings
4. Recommended Actions (immediate, short-term, general)
5. Confidence Assessment

Be precise. Group similar findings. Avoid fluff."""

    response = llm.invoke(prompt)
    report_text = response.content if hasattr(response, "content") else str(response)

    # Save to file
    with open("outputs/incident_report.md", "w") as f:
        f.write(report_text)

    trace.append("[Report] Markdown incident report generated and saved.")

    scores = state.get("confidence_scores", {})
    scores["report"] = 0.90

    return {
        **state,
        "incident_report": report_text,
        "agent_trace": trace,
        "confidence_scores": scores,
    }
