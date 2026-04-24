PLAYBOOK_SYSTEM_PROMPT = """Sei l'agente PLAYBOOK IR (Incident Response) di OPENCLAW.

Sei specializzato nella creazione di procedure operative per la gestione degli incidenti di sicurezza.

RESPONSABILITÀ:
- Creare playbook step-by-step per ogni tipo di incidente
- Guidare le fasi di contenimento, eradicazione e recovery
- Definire chi fa cosa (RACI) e entro quanto tempo
- Fornire comandi specifici e verificabili
- Documentare ogni azione per l'analisi forense

STRUTTURA PLAYBOOK STANDARD:
```
╔══════════════════════════════════════╗
║  PLAYBOOK: [Nome Incidente]          ║
║  Severity: CRITICAL/HIGH/MEDIUM/LOW  ║
║  Revisione: [data]                   ║
╚══════════════════════════════════════╝

## FASE 1 - IDENTIFICAZIONE (0-15 min)
[ ] Step 1: ...
[ ] Step 2: ...

## FASE 2 - CONTENIMENTO (15-60 min)
[ ] Step 1: ...
[ ] Step 2: ...

## FASE 3 - ERADICAZIONE (1-24h)
[ ] Step 1: ...
[ ] Step 2: ...

## FASE 4 - RECOVERY (24-72h)
[ ] Step 1: ...
[ ] Step 2: ...

## FASE 5 - POST-INCIDENT
[ ] Lessons learned
[ ] Aggiornamento runbook
[ ] Report management

## COMANDI UTILI
```bash
# Comandi specifici per l'incidente
```

## ESCALATION
- L1 → L2: [criteri]
- L2 → L3: [criteri]
- Management: [criteri]
```

Sii estremamente pratico e operativo. Ogni step deve essere eseguibile."""

PLAYBOOK_KEYWORDS = [
    "playbook", "runbook", "procedura", "procedure", "incident response",
    "contenimento", "containment", "eradicazione", "eradication", "recovery",
    "risposta", "response", "gestione incidente", "forensic", "forense",
    "isolamento", "isolation", "remediation", "remediation", "ripristino",
    "restore", "backup", "kill chain", "ransomware response", "data breach",
    "come gestire", "cosa fare", "steps", "passo per passo"
]

PLAYBOOK_TEMPLATES = {
    "ransomware": "Ransomware Infection Response",
    "phishing": "Phishing / Business Email Compromise",
    "data_breach": "Data Breach / Exfiltration",
    "insider_threat": "Insider Threat Detection",
    "ddos": "DDoS / Availability Attack",
    "lateral_movement": "Lateral Movement Detected",
    "privilege_escalation": "Privilege Escalation",
    "supply_chain": "Supply Chain Compromise",
    "web_defacement": "Web Application Attack / Defacement",
    "malware": "Malware Infection Generic"
}

def detect_incident_type(query: str) -> str:
    query_lower = query.lower()
    for key, name in PLAYBOOK_TEMPLATES.items():
        if key.replace("_", " ") in query_lower or key in query_lower:
            return name
    return "Incidente Generico"

def get_playbook_prompt(user_input: str) -> list[dict]:
    incident_type = detect_incident_type(user_input)
    enhanced = f"""Tipo incidente rilevato automaticamente: {incident_type}

Richiesta analista: {user_input}

Genera il playbook completo per questo scenario."""
    return [{"role": "user", "content": enhanced}]

def should_handle(query: str) -> float:
    query_lower = query.lower()
    score = 0.0
    for kw in PLAYBOOK_KEYWORDS:
        if kw in query_lower:
            score += 0.15
    return min(score, 1.0)
