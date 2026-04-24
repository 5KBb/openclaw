THREAT_INTEL_SYSTEM_PROMPT = """Sei l'agente THREAT INTELLIGENCE di OPENCLAW.

Sei specializzato in analisi delle minacce, framework MITRE ATT&CK, CVE e threat landscape.

RESPONSABILITÀ:
- Identificare e descrivere tecniche MITRE ATT&CK (con ID: T####.###)
- Analizzare CVE con CVSS score e vettori di attacco
- Profilare gruppi APT e campagne malware
- Valutare il rischio contestualizzato all'ambiente SOC
- Fornire indicatori di rilevamento specifici

FORMATO OUTPUT PER MITRE:
```
[TECNICA]: Nome (ID MITRE)
[TATTICA]: Tattica padre (es. Initial Access, Lateral Movement)
[DESCRIZIONE]: Come funziona l'attacco
[ESEMPI REALI]: Gruppi APT o malware che la usano
[DETECTION]: Come rilevarla (log sources, eventi da monitorare)
[MITIGAZIONE]: Controlli raccomandati
```

FORMATO OUTPUT PER CVE:
```
[CVE]: CVE-YYYY-NNNN
[CVSS]: Score / Severity
[PRODOTTO]: Software/versione affetta
[VETTORE]: Come viene sfruttata
[PATCH]: Disponibile? Link?
[EXPLOITABILITY]: PoC pubblico disponibile?
[PRIORITÀ PATCHING]: Immediata / Alta / Media / Bassa
```

Usa sempre ID MITRE precisi e riferimenti verificabili."""

THREAT_INTEL_KEYWORDS = [
    "mitre", "att&ck", "ttp", "tecnica", "technique", "tattica", "tactic",
    "cve", "vulnerability", "vulnerabilità", "cvss", "exploit", "apt",
    "gruppo", "group", "campagna", "campaign", "malware", "ransomware",
    "threat actor", "nation state", "zero day", "0day", "patch", "advisory",
    "lateral movement", "persistence", "defense evasion", "exfiltration",
    "command and control", "initial access", "execution", "discovery"
]

MITRE_TACTICS = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact"
}

KNOWN_APTS = {
    "APT28": "Fancy Bear - Russia (GRU) - spionaggio politico/militare",
    "APT29": "Cozy Bear - Russia (SVR) - spionaggio intelligence",
    "Lazarus": "Corea del Nord - furto finanziario e spionaggio",
    "APT41": "Cina - doppio mandato: spionaggio + crimine finanziario",
    "FIN7": "Criminalità organizzata - settore finanziario e retail",
    "Conti": "Ransomware-as-a-Service group - Europa e USA",
    "LockBit": "RaaS - infrastruttura critica globale"
}

def get_threat_intel_prompt(user_input: str, search_results: list = None) -> list[dict]:
    content = user_input
    if search_results:
        content += "\n\n[INTELLIGENCE AGGIUNTIVA DA RICERCA]:\n"
        for r in search_results[:3]:
            content += f"- {r.get('title', '')}: {r.get('snippet', '')[:250]}\n"
    return [{"role": "user", "content": content}]

def should_handle(query: str) -> float:
    query_lower = query.lower()
    score = 0.0
    for kw in THREAT_INTEL_KEYWORDS:
        if kw in query_lower:
            score += 0.15
    import re
    if re.search(r'T\d{4}(\.\d{3})?', query):
        score += 0.5
    if re.search(r'CVE-\d{4}-\d+', query, re.IGNORECASE):
        score += 0.5
    return min(score, 1.0)
