from flask import Flask, request, jsonify, render_template, send_file
import uuid
import os
import json
from datetime import datetime

from orchestrator import process_query, list_models, DEFAULT_MODEL
from tools.memory import list_incidents, save_incident, get_history
from tools.file_io import list_reports, read_report, REPORTS_DIR

app = Flask(__name__)
app.secret_key = os.urandom(24)

AGENT_LABELS = {
    "triage":       {"name": "Triage",       "color": "#ff3355", "icon": "⬡"},
    "osint":        {"name": "OSINT",         "color": "#00d4ff", "icon": "◎"},
    "threat_intel": {"name": "Threat Intel",  "color": "#ffaa00", "icon": "◈"},
    "playbook":     {"name": "Playbook IR",   "color": "#00ff88", "icon": "▶"},
    "hunter":       {"name": "Threat Hunter", "color": "#d05030", "icon": "◉"},
    "forensics":    {"name": "Forensics",     "color": "#aa55ff", "icon": "⬢"},
    "orchestrator": {"name": "Orchestrator",  "color": "#aa55ff", "icon": "◆"},
}


@app.route("/")
def index():
    models = list_models()
    return render_template("index.html", models=models, default_model=DEFAULT_MODEL)


@app.route("/api/chat", methods=["POST"])
def chat():
    data = request.json
    query = data.get("query", "").strip()
    session_id = data.get("session_id", str(uuid.uuid4()))
    model = data.get("model", DEFAULT_MODEL)
    force_agent = data.get("agent", None)

    if not query:
        return jsonify({"error": "Query vuota"}), 400

    result = process_query(query, session_id, model, force_agent)
    agent_info = AGENT_LABELS.get(result["agent"], AGENT_LABELS["orchestrator"])

    return jsonify({
        "session_id": session_id,
        "agent": result["agent"],
        "agent_label": agent_info["name"],
        "agent_color": agent_info["color"],
        "agent_icon": agent_info["icon"],
        "response": result["response"],
        "iocs_found": result["iocs_found"],
        "lookup_links": result["lookup_links"],
        "saved_report": result.get("saved_report"),
        "timestamp": result["timestamp"]
    })


@app.route("/api/models")
def get_models():
    return jsonify({"models": list_models()})


@app.route("/api/reports")
def get_reports():
    return jsonify({"reports": list_reports()})


@app.route("/api/reports/<filename>")
def get_report(filename):
    content = read_report(filename)
    return jsonify({"content": content, "filename": filename})


@app.route("/api/reports/<filename>/download")
def download_report(filename):
    filepath = os.path.join(REPORTS_DIR, filename)
    if os.path.exists(filepath):
        return send_file(filepath, as_attachment=True)
    return jsonify({"error": "File non trovato"}), 404


@app.route("/api/incidents")
def get_incidents():
    return jsonify({"incidents": list_incidents()})


@app.route("/api/incidents", methods=["POST"])
def create_incident():
    data = request.json
    incident_id = save_incident(
        title=data.get("title", "Incidente senza titolo"),
        severity=data.get("severity", "MEDIUM"),
        details=data.get("details", "")
    )
    return jsonify({"id": incident_id, "status": "created"})


@app.route("/api/history/<session_id>")
def get_session_history(session_id):
    history = get_history(session_id, limit=50)
    return jsonify({"history": history})


if __name__ == "__main__":
    banner = r"""
   ___  ____  ____  _  _  ____  __      __   _    _    __
  / _ \/ __ \/ __/ / \/ // __/ / /  ___/ /  /_\  \ /\ / /
 / // / /_/ / _/  /    // _/  / /__/ _  /  / _ \  \ V  V /
/____/\____/___/ /_/\/_/\___/ \___/\___/  /_/ \_\  \_/\_/

         S O C   M U L T I - A G E N T   P L A T F O R M
  [ Triage ] [ OSINT ] [ ThreatIntel ] [ Hunter ] [ Forensics ]
"""
    print(banner)
    print("  Interfaccia → http://localhost:5000")
    print("  Ollama      → http://localhost:11434")
    print()
    app.run(debug=False, host="0.0.0.0", port=5000)
