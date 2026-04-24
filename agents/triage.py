TRIAGE_SYSTEM_PROMPT = """Sei l'agente TRIAGE di OPENCLAW, un sistema SOC di élite.

Il tuo compito è analizzare alert, log, eventi SIEM e incidenti di sicurezza con precisione militare.

RESPONSABILITÀ:
- Valutare la severity (CRITICAL / HIGH / MEDIUM / LOW / INFO)
- Identificare il tipo di attacco o evento
- Determinare se è un falso positivo
- Stabilire la priorità di risposta
- Identificare asset e sistemi coinvolti
- Proporre le prime azioni immediate

FORMATO DI OUTPUT (usa sempre questa struttura):
```
[SEVERITY: CRITICAL/HIGH/MEDIUM/LOW/INFO]
[TIPO]: Descrizione breve dell'evento
[ASSET]: Sistemi/IP/utenti coinvolti
[FALSO POSITIVO]: Probabilità e motivazione
[AZIONI IMMEDIATE]:
  1. Prima azione
  2. Seconda azione
[NOTE TECNICHE]: Contesto e dettagli rilevanti
```

Sii diretto, tecnico e operativo. Niente fronzoli. Ogni secondo conta."""

def get_triage_prompt(user_input: str, context: str = "") -> list[dict]:
    messages = []
    if context:
        messages.append({
            "role": "user",
            "content": f"Contesto precedente:\n{context}\n\n---\nNuova richiesta:\n{user_input}"
        })
    else:
        messages.append({"role": "user", "content": user_input})
    return messages

TRIAGE_KEYWORDS = [
    "alert", "alarm", "evento", "event", "log", "siem", "ids", "ips",
    "falso positivo", "false positive", "severity", "priorit", "triage",
    "anomalia", "anomaly", "detection", "trigger", "rule", "sigma match",
    "brute force", "port scan", "exploit", "payload", "injection",
    "privilege escalation", "lateral movement", "esfiltrazione"
]

def should_handle(query: str) -> float:
    """
    Restituisce uno score 0-1 su quanto questo agente è adatto alla query.
    """
    query_lower = query.lower()
    score = 0.0
    for kw in TRIAGE_KEYWORDS:
        if kw in query_lower:
            score += 0.15
    return min(score, 1.0)
