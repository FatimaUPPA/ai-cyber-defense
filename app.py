import json, os, uuid, traceback
from pathlib import Path
import gradio as gr
from pipeline import build_graph

SAMPLE_LOG_PATH = Path(__file__).parent / "data" / "security_logs.json"
os.makedirs("outputs", exist_ok=True)

AVAILABLE_MODELS = ["llama3.1:8b", "llama3.2:3b", "mistral:7b", "gemma2:9b"]

def run_analysis(log_file, model_name, use_memory):
    print(f"\n🚀 Starting analysis | model={model_name} | memory={use_memory}")
    try:
        if log_file is not None:
            with open(log_file, "r") as f:
                raw_logs = json.load(f)
        else:
            with open(SAMPLE_LOG_PATH, "r") as f:
                raw_logs = json.load(f)
        print(f"✅ Loaded {len(raw_logs)} events")
        graph = build_graph(model_name=model_name, use_memory=use_memory)
        config = {"configurable": {"thread_id": str(uuid.uuid4())}} if use_memory else {}
        initial_state = {"raw_logs": raw_logs, "validated_logs": [], "anomalies": [],
            "classified_threats": [], "incident_report": "", "needs_report": False,
            "agent_trace": [], "confidence_scores": {}}
        print("⚙️  Running pipeline...")
        final_state = graph.invoke(initial_state, config=config)
        print("✅ Pipeline complete")
        report  = final_state.get("incident_report", "_No report generated._")
        threats = final_state.get("classified_threats", [])
        trace   = final_state.get("agent_trace", [])
        scores  = final_state.get("confidence_scores", {})
        groups  = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for t in threats:
            groups[t.get("severity","low")] = groups.get(t.get("severity","low"),0) + 1
        stats_md = f"### 📊 Summary\n| Metric | Value |\n|--------|-------|\n| Events | {len(raw_logs)} |\n| Threats | {len(threats)} |\n| 🔴 Critical | {groups['critical']} |\n| 🟠 High | {groups['high']} |\n| 🟡 Medium | {groups['medium']} |\n| 🟢 Low | {groups['low']} |\n| Model | `{model_name}` |"
        conf_md = "### 🤖 Confidence Scores\n" + "\n".join(
            f"- **{a.capitalize()}**: {'█'*int(s*10)}{'░'*(10-int(s*10))} {s:.0%}"
            for a, s in scores.items())
        trace_md = "### 🔍 Agent Trace\n" + "\n".join(f"- {t}" for t in trace)
        return report or "_Empty report — check Ollama is running._", stats_md, conf_md, trace_md
    except Exception:
        err = traceback.format_exc()
        print(f"\n❌ ERROR:\n{err}")
        return f"## ❌ Error\n```\n{err}\n```", "### ❌ Failed", "### ❌ Failed", f"```\n{err}\n```"

with gr.Blocks(title="AI Cyber Defense") as demo:
    gr.HTML("<div style='text-align:center;padding:1rem'><h1>🛡️ AI Cyber Defense</h1><p style='color:#aaa'>Multi-agent threat detection — LangGraph + Ollama</p></div>")
    with gr.Row():
        with gr.Column(scale=1):
            gr.Markdown("### ⚙️ Configuration")
            log_file   = gr.File(label="Upload JSON log (empty = sample)", file_types=[".json"], type="filepath")
            model_drop = gr.Dropdown(choices=AVAILABLE_MODELS, value="llama3.1:8b", label="Ollama model")
            use_memory = gr.Checkbox(value=True, label="Enable agent memory")
            run_btn    = gr.Button("🚀 Analyse logs", variant="primary", size="lg")
        with gr.Column(scale=2):
            stats_out = gr.Markdown(value="_Results will appear here._")
            conf_out  = gr.Markdown()
    gr.Markdown("---")
    with gr.Tabs():
        with gr.TabItem("📄 Incident Report"):
            report_out = gr.Markdown(value="_Click Analyse logs to start._")
        with gr.TabItem("🔍 Agent Trace"):
            trace_out = gr.Markdown()
    run_btn.click(fn=run_analysis, inputs=[log_file, model_drop, use_memory],
                  outputs=[report_out, stats_out, conf_out, trace_out])

if __name__ == "__main__":
    demo.launch()
