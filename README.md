<div align="center">

```
 ██████╗ ██████╗ ███████╗███╗   ██╗ ██████╗██╗      █████╗ ██╗    ██╗
██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║     ██╔══██╗██║    ██║
██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║     ██║     ███████║██║ █╗ ██║
██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║██║     ██║     ██╔══██║██║███╗██║
╚██████╔╝██║     ███████╗██║ ╚████║╚██████╗███████╗██║  ██║╚███╔███╔╝
 ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝ ╚═════╝╚══════╝╚═╝  ╚═╝ ╚══╝╚══╝
```

**Multi-agent SOC system powered by local LLMs. No cloud. No API keys. No data leaves your machine.**

[![Python](https://img.shields.io/badge/Python-3.10+-3776ab?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Ollama](https://img.shields.io/badge/Ollama-local_LLM-black?style=flat-square)](https://ollama.com)
[![Flask](https://img.shields.io/badge/Flask-3.0+-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

</div>

---

## What is OpenClaw?

OpenClaw is a **local multi-agent system for SOC operations** that runs entirely on your machine using [Ollama](https://ollama.com). You feed it an alert, an IOC, a MITRE technique, or an incident — and the right specialist agent takes over automatically.

No cloud. No subscriptions. No sensitive data leaving your infrastructure.

It's designed for security analysts who want the power of AI-assisted triage, OSINT, threat hunting and forensics without trusting a third-party API with their logs and IOCs.

---

## Agents

Each agent has a dedicated system prompt, keyword-based routing score, and specialized output format.

| Agent | Trigger | What it does |
|-------|---------|--------------|
| **⬡ Triage** | Alerts, log events, SIEM matches | Severity classification, false positive assessment, immediate actions |
| **◎ OSINT** | IPs, domains, hashes, URLs | IOC reputation, geolocation, lookup links (VT, Shodan, AbuseIPDB, OTX) |
| **◈ Threat Intel** | CVEs, APT groups, MITRE TTPs | ATT&CK mapping, threat actor profiles, detection context |
| **▶ Playbook IR** | Incident types (ransomware, phishing…) | Step-by-step incident response procedures, auto-saved as reports |
| **◉ Threat Hunter** | Detection rules, hunting hypotheses | Sigma rules, KQL (Sentinel), SPL (Splunk), YARA — ready to deploy |
| **⬢ Forensics** | Artifacts, Event IDs, memory dumps | Windows artifact analysis, timeline reconstruction, chain of custody |

The **Orchestrator** routes each query to the best agent automatically using a keyword-scoring system. You can also force a specific agent from the UI.

---

## Demo

```
User → "Analyze this alert: 47 failed logins in 5 minutes from 192.168.1.105 targeting DC01, user: administrator"

[SEVERITY: HIGH]
[TYPE]: Brute Force / Credential Stuffing — targeting privileged account on domain controller
[ASSET]: DC01 (192.168.1.105), account: administrator
[FALSE POSITIVE]: Low probability — 47 attempts in 5 minutes is anomalous for any legitimate use case
[IMMEDIATE ACTIONS]:
  1. Block source IP at firewall and EDR level
  2. Verify administrator account is not compromised — check for successful auth (Event ID 4624)
  3. Enable account lockout policy if not already active
  4. Correlate with lateral movement indicators on DC01
[TECHNICAL NOTES]: High-frequency authentication failure on privileged account targeting AD infrastructure...
```

```
User → "Write a Sigma rule to detect base64-encoded PowerShell with outbound connection"

title: Encoded PowerShell with Outbound Network Connection
id: a4f2c891-...
status: experimental
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc '
  condition: selection
level: high
```

---

## Features

- **Automatic agent routing** — keyword scoring selects the best agent for each query, no manual selection needed
- **IOC auto-extraction** — IPs, domains, MD5/SHA1/SHA256 hashes, emails and URLs are extracted from free text and enriched automatically
- **Geolocation + lookup links** — for every IOC, one-click links to VirusTotal, AbuseIPDB, Shodan, OTX AlienVault, URLScan, ThreatFox
- **Conversation memory** — SQLite-backed session history keeps context across a full investigation
- **Auto-generated reports** — Playbook and Forensics responses are automatically saved as local markdown files
- **Model-agnostic** — works with any model available in Ollama (llama3.2, mistral, deepseek-r1, etc.)
- **Web UI included** — clean browser interface, no terminal needed for day-to-day use
- **100% offline capable** — after initial model download, zero network required

---

## Architecture

```
openclaw/
├── main.py               # Flask app — REST API + UI routing
├── orchestrator.py       # Agent selector + Ollama caller + IOC enrichment
├── agents/
│   ├── triage.py         # Alert analysis, severity, false positive scoring
│   ├── osint.py          # IOC lookup, geolocation, reputation
│   ├── threat_intel.py   # MITRE ATT&CK, CVE, APT groups
│   ├── playbook.py       # Incident response procedures
│   ├── hunter.py         # Sigma / KQL / SPL / YARA rule generation
│   └── forensics.py      # Digital forensics, artifact analysis
├── tools/
│   ├── memory.py         # SQLite: sessions, IOC cache, incident tracker
│   ├── web_search.py     # DuckDuckGo OSINT + ip-api.com geolocation
│   └── file_io.py        # Report generation and management
├── templates/
│   └── index.html        # Web UI
└── data/
    ├── openclaw.db       # Local SQLite database
    └── reports/          # Auto-generated markdown reports
```

**Request flow:**

```
Query → extract_iocs() → select_agent() → build_prompt() → call_ollama() → enrich_response() → UI
```

---

## Quick Start

### Prerequisites

- Python 3.10+
- [Ollama](https://ollama.com) installed and running

### Installation

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/openclaw.git
cd openclaw

# 2. Pull a model (pick one based on your RAM)
ollama pull llama3.2          # 8GB RAM — recommended
ollama pull llama3.2:3b       # 4GB RAM — lightweight
ollama pull mistral           # 8GB RAM — strong at technical text
ollama pull deepseek-r1:7b    # 8GB RAM — best reasoning

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Launch
python main.py
# or on Windows: double-click start.bat
```

Open **http://localhost:5000** in your browser.

---

## Recommended Models

| Model | RAM | Best for |
|-------|-----|----------|
| `llama3.2:3b` | 4 GB | Quick analysis, low-resource environments |
| `llama3.2` | 8 GB | Balanced — good for all agents |
| `mistral:7b` | 8 GB | Technical content, rule generation |
| `deepseek-r1:7b` | 8 GB | Complex reasoning, forensics, threat intel |

You can switch model from the UI at any time.

---

## Example Queries

**Triage**
```
Alert: failed login from 10.0.0.55 on FILESERVER01, 23 attempts, user: svc_backup
```

**OSINT**
```
Lookup IOC: 185.220.101.45 — found in firewall egress logs
```

**Threat Intel**
```
Explain MITRE T1059.001 and how to detect it in Splunk
```

**Playbook IR**
```
Create incident response playbook for ransomware — 3 production servers encrypted
```

**Threat Hunter**
```
Write a Sigma rule for encoded PowerShell spawning outbound connections
```

**Forensics**
```
Analyze these Windows Event IDs: 4688, 4697, 7045 found on a compromised host
```

---

## Privacy & Security

All analysis happens locally. OpenClaw does not:
- Send queries or logs to any external API
- Require cloud accounts or API keys
- Store data outside your machine

The only optional external calls are:
- `ip-api.com` — free geolocation for IP lookup (no key required)
- `api.duckduckgo.com` — OSINT search enrichment (no key required)

Both can be removed by editing `tools/web_search.py` if you need full air-gap operation.

---

## Contributing

PRs welcome. If you're a SOC analyst with ideas for new agents, prompt improvements, or detection rules — open an issue.

---

## License

MIT — see [LICENSE](LICENSE)

---

<div align="center">
Built for analysts. Runs local. Stays private.
</div>
