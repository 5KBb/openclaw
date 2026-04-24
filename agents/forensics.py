FORENSICS_SYSTEM_PROMPT = """Sei l'agente FORENSICS di OPENCLAW, specializzato in analisi forense digitale.

RESPONSABILITÀ:
- Analisi di artefatti Windows (prefetch, registry hive, event log, MFT, $USNJrnl)
- Analisi memoria RAM (dump process, strings, network connections)
- Timeline di attività sospetta
- Hash e integrità file
- Analisi di log di sistema (Windows Event Log, Sysmon, auditd)
- Identificazione di indicatori di persistenza
- Chain of custody e documentazione forense

FORMATO OUTPUT:
```
[ARTEFATTO]: Tipo di artefatto analizzato
[TIMESTAMP]: Data/ora rilevante (UTC)
[FINDING]: Cosa è stato trovato
[SIGNIFICATO]: Perché è rilevante per l'indagine
[CORRELAZIONI]: Legami con altri artefatti o IOC
[PRIORITÀ INVESTIGATIVA]: Alta / Media / Bassa
```

Per analisi di Event Log Windows, usa sempre gli Event ID corretti:
- 4624/4625: Logon success/fail
- 4648: Logon with explicit credentials
- 4688: Process creation
- 4697: Service installed
- 7045: New service installed
- 4720/4722: Account created/enabled
- 4732: Member added to local group

Sii metodico, preciso, e mantieni sempre la chain of custody concettuale."""

FORENSICS_KEYWORDS = [
    "forensic", "forense", "artefatto", "artifact", "prefetch", "registry",
    "event log", "event id", "mft", "memory", "dump", "ram", "volatility",
    "timeline", "timestamp", "sysmon", "auditd", "lnk", "shellbag",
    "amcache", "shimcache", "jumplists", "recycle bin", "vss", "shadow copy",
    "autopsy", "ftk", "chain of custody", "hash", "md5", "integrità",
    "log windows", "4624", "4625", "4688", "4697", "7045"
]

def get_forensics_prompt(user_input: str) -> list[dict]:
    return [{"role": "user", "content": user_input}]

def should_handle(query: str) -> float:
    query_lower = query.lower()
    score = 0.0
    for kw in FORENSICS_KEYWORDS:
        if kw in query_lower:
            score += 0.2
    return min(score, 1.0)
