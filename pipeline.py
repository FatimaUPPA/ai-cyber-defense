"""
Build and compile the LangGraph state graph for the cyber defense pipeline.
"""

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver

from agents.state import AgentState
from agents.nodes import ingest_agent, detect_agent, classify_agent, report_agent


def should_classify(state: AgentState) -> str:
    """Route from detect: go to classify if anomalies found, else end."""
    return "classify" if state.get("anomalies") else END


def should_report(state: AgentState) -> str:
    """Route from classify: go to report if threats found, else end."""
    return "report" if state.get("needs_report") else END


def build_graph(model_name: str = "llama3.1:8b", use_memory: bool = True):
    """
    Build the compiled LangGraph pipeline.

    Nodes: ingest → detect →(conditional)→ classify →(conditional)→ report
    """
    # Wrap nodes to inject model_name
    def ingest(state):  return ingest_agent(state,   model_name)
    def detect(state):  return detect_agent(state,   model_name)
    def classify(state):return classify_agent(state, model_name)
    def report(state):  return report_agent(state,   model_name)

    graph = StateGraph(AgentState)

    graph.add_node("ingest",   ingest)
    graph.add_node("detect",   detect)
    graph.add_node("classify", classify)
    graph.add_node("report",   report)

    graph.set_entry_point("ingest")
    graph.add_edge("ingest", "detect")
    graph.add_conditional_edges("detect",   should_classify)
    graph.add_conditional_edges("classify", should_report)
    graph.add_edge("report", END)

    checkpointer = MemorySaver() if use_memory else None
    return graph.compile(checkpointer=checkpointer)
