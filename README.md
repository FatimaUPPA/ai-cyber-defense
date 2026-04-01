# 🛡️ AI Cyber Defense

A multi-agent cybersecurity threat detection system built with **LangGraph**, **LangChain**, and **Ollama** — served via a **Gradio** dashboard. No API keys required.

## Architecture

```
Security Logs → [Ingest Agent] → [Detect Agent] → [Classify Agent] → [Report Agent] → Dashboard
```

Each agent is a LangGraph node with a specific role:

| Agent | Role |
|-------|------|
| **Ingest** | Parse and validate raw log entries |
| **Detect** | Find threats using pattern/anomaly detection tools |
| **Classify** | Enrich threats with MITRE ATT&CK IDs and risk scores |
| **Report** | Generate a structured markdown incident report via LLM |

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) installed and running locally
- A pulled model, e.g. `ollama pull llama3.1:8b`

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/ai-cyber-defense.git
cd ai-cyber-defense
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python app.py
```

Then open [http://localhost:7860](http://localhost:7860) in your browser.

- Upload your own `.json` security log, or leave blank to use the bundled sample
- Select your Ollama model
- Click **Analyse logs**

## Log Format

Each event in your JSON log should follow this structure:

```json
{
  "timestamp": "2024-01-15T08:23:11Z",
  "event_type": "login_failure",
  "user": "admin",
  "ip": "192.168.1.105",
  "country": "FR",
  "service": "ssh"
}
```

Supported event types: `login_failure`, `login_success`, `privilege_escalation`, `data_exfiltration`, `port_scan`, `malware_detected`, `config_change`

## Project Structure

```
ai-cyber-defense/
├── app.py                  # Gradio dashboard
├── pipeline.py             # LangGraph graph builder
├── agents/
│   ├── state.py            # Shared AgentState TypedDict
│   └── nodes.py            # Ingest / Detect / Classify / Report agents
├── tools/
│   └── detection_tools.py  # Pattern detector, anomaly detector, threat lookup
├── data/
│   └── security_logs.json  # Sample security log (20 events)
├── outputs/                # Generated markdown reports (git-ignored)
└── requirements.txt
```

## Detected Threat Types

| Threat | MITRE ID | Default Risk |
|--------|----------|-------------|
| Brute force | T1110 | 75 |
| Credential stuffing | T1110.004 | 85 |
| Foreign login | T1078 | 70 |
| Data exfiltration | T1041 | 95 |
| Privilege escalation | T1068 | 90 |
| Malware | T1204 | 98 |
| Port scan | T1046 | 55 |
| Config change | T1562 | 40 |

## License

MIT
