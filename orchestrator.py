import requests
import json
from datetime import datetime

from agents.triage import TRIAGE_SYSTEM_PROMPT, get_triage_prompt, should_handle as triage_score
from agents.osint import OSINT_SYSTEM_PROMPT, get_osint_prompt, should_handle as osint_score, build_lookup_links
from agents.threat_intel import THREAT_INTEL_SYSTEM_PROMPT, get_threat_intel_prompt, should_handle as threat_score
from agents.playbook import PLAYBOOK_SYSTEM_PROMPT, get_playbook_prompt, should_handle as playbook_score
from agents.hunter import HUNTER_SYSTEM_PROMPT, get_hunter_prompt, should_handle as hunter_score
from agents.forensics import FORENSICS_SYSTEM_PROMPT, get_forensics_prompt, should_handle as forensics_score
from tools.memory import save_message, get_history
from tools.web_search import search_web, lookup_ip, extract_iocs
from tools.file_io import save_report

OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "llama3.2"

ORCHESTRATOR_SYSTEM = """Sei OPENCLAW, un sistema SOC Agent di élite composto da agenti specializzati.
Agenti disponibili: Triage, OSINT, Threat Intel, Playbook IR, Threat Hunter, Forensics.

Quando ricevi una richiesta generica, presentati brevemente e guida l'analista verso l'agente giusto.
Rispondi sempre in italiano, in modo professionale e operativo."""


def select_agent(query: str) -> str:
    scores = {
        "triage":       triage_score(query),
        "osint":        osint_score(query),
        "threat_intel": threat_score(query),
        "playbook":     playbook_score(query),
        "hunter":       hunter_score(query),
        "forensics":    forensics_score(query),
    }
    best = max(scores, key=scores.get)
    return best if scores[best] >= 0.1 else "orchestrator"


def call_ollama(system_prompt: str, messages: list[dict], model: str = DEFAULT_MODEL) -> str:
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system_prompt}] + messages,
        "stream": False,
        "options": {"temperature": 0.3, "num_ctx": 8192}
    }
    try:
        resp = requests.post(OLLAMA_URL, json=payload, timeout=180)
        resp.raise_for_status()
        return resp.json().get("message", {}).get("content", "Nessuna risposta dall'agente.")
    except requests.exceptions.ConnectionError:
        return (
            "[ERRORE CRITICO] OLLAMA NON RAGGIUNGIBILE\n\n"
            "Avvia Ollama sul tuo PC:\n"
            "```\nollama serve\n```\n\n"
            f"Verifica che il modello sia installato:\n"
            f"```\nollama pull {model}\n```\n\n"
            "Poi ricarica questa pagina."
        )
    except Exception as e:
        return f"[ERRORE] {str(e)}"


def process_query(query: str, session_id: str, model: str = DEFAULT_MODEL, force_agent: str = None) -> dict:
    history = get_history(session_id, limit=10)
    save_message(session_id, "user", query, "user")

    extracted_iocs = extract_iocs(query)
    has_iocs = any(v for v in extracted_iocs.values())

    agent = force_agent if force_agent else select_agent(query)

    geo_data = None
    search_results = None
    lookup_links = {}

    # Arricchimento contestuale automatico
    if agent == "osint" or has_iocs:
        if extracted_iocs.get("ip"):
            ip = extracted_iocs["ip"][0]
            geo_data = lookup_ip(ip)
            lookup_links.update(build_lookup_links(ip, "ip"))
        if extracted_iocs.get("md5"):
            lookup_links.update(build_lookup_links(extracted_iocs["md5"][0], "md5"))
        if extracted_iocs.get("sha256"):
            lookup_links.update(build_lookup_links(extracted_iocs["sha256"][0], "sha256"))
        if extracted_iocs.get("domini"):
            lookup_links.update(build_lookup_links(extracted_iocs["domini"][0], "domain"))
        search_results = search_web(query + " malware threat IOC", num_results=3)

    if agent in ("threat_intel", "hunter"):
        search_results = search_web(query + " MITRE ATT&CK security threat", num_results=3)

    # Costruisci messaggi
    if agent == "triage":
        system_prompt = TRIAGE_SYSTEM_PROMPT
        messages = get_triage_prompt(query)
    elif agent == "osint":
        system_prompt = OSINT_SYSTEM_PROMPT
        messages = get_osint_prompt(query, geo_data, search_results)
    elif agent == "threat_intel":
        system_prompt = THREAT_INTEL_SYSTEM_PROMPT
        messages = get_threat_intel_prompt(query, search_results)
    elif agent == "playbook":
        system_prompt = PLAYBOOK_SYSTEM_PROMPT
        messages = get_playbook_prompt(query)
    elif agent == "hunter":
        system_prompt = HUNTER_SYSTEM_PROMPT
        messages = get_hunter_prompt(query)
    elif agent == "forensics":
        system_prompt = FORENSICS_SYSTEM_PROMPT
        messages = get_forensics_prompt(query)
    else:
        system_prompt = ORCHESTRATOR_SYSTEM
        messages = [{"role": "user", "content": query}]

    # Aggiungi storia conversazione
    if history:
        ctx = [{"role": h["role"] if h["role"] != "user_input" else "user", "content": h["content"]}
               for h in history[-4:]]
        messages = ctx + messages

    response = call_ollama(system_prompt, messages, model)
    save_message(session_id, "assistant", response, agent)

    # Auto-salva report per playbook e forensics
    saved_report = None
    if agent in ("playbook", "forensics") and len(response) > 200:
        title = f"{agent}_{datetime.now().strftime('%Y%m%d_%H%M')}"
        path = save_report(title, response, report_type=agent)
        saved_report = path

    return {
        "agent": agent,
        "response": response,
        "iocs_found": extracted_iocs if has_iocs else {},
        "lookup_links": lookup_links,
        "saved_report": saved_report,
        "timestamp": datetime.now().isoformat()
    }


def list_models() -> list[str]:
    try:
        resp = requests.get("http://localhost:11434/api/tags", timeout=5)
        return [m["name"] for m in resp.json().get("models", [])]
    except:
        return []
