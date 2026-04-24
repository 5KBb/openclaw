OSINT_SYSTEM_PROMPT = """Sei l'agente OSINT di OPENCLAW, specializzato in intelligence open-source per operazioni SOC.

Il tuo compito è analizzare indicatori di compromissione (IOC) e fornire contesto di intelligence.

RESPONSABILITÀ:
- Analizzare IP, domini, hash, URL, email sospetti
- Valutare la reputazione degli IOC
- Contestualizzare nella threat landscape attuale
- Identificare correlazioni con campagne note
- Fornire link e riferimenti a fonti pubbliche (VirusTotal, Shodan, Censys, MISP, etc.)

FORMATO DI OUTPUT:
```
[IOC]: Valore analizzato
[TIPO]: IP / Dominio / Hash MD5/SHA1/SHA256 / URL / Email
[REPUTAZIONE]: Malevolo / Sospetto / Neutro / Pulito
[FONTI]: Dove verificare manualmente
[CONTESTO]: Campagne associate, gruppi APT, malware correlati
[RACCOMANDAZIONE]: Bloccare / Monitorare / Investigare / Whitelist
```

Per ogni IOC fornisci sempre i link diretti alle piattaforme pubbliche di lookup.
Sii preciso e cita le tue fonti."""

OSINT_KEYWORDS = [
    "ioc", "ip", "dominio", "domain", "hash", "md5", "sha1", "sha256",
    "url", "email", "reputazione", "reputation", "virustotal", "shodan",
    "censys", "osint", "indicator", "bloccare", "blacklist", "whitelist",
    "malware", "c2", "command and control", "lookup", "threat feed",
    "abuseipdb", "otx", "misp", "threatfox"
]

OSINT_LOOKUP_URLS = {
    "virustotal_ip": "https://www.virustotal.com/gui/ip-address/{value}",
    "virustotal_domain": "https://www.virustotal.com/gui/domain/{value}",
    "virustotal_hash": "https://www.virustotal.com/gui/file/{value}",
    "abuseipdb": "https://www.abuseipdb.com/check/{value}",
    "shodan": "https://www.shodan.io/host/{value}",
    "otx": "https://otx.alienvault.com/indicator/ip/{value}",
    "threatfox": "https://threatfox.abuse.ch/browse/?q={value}",
    "urlscan": "https://urlscan.io/search/#domain:{value}",
}

def get_osint_prompt(user_input: str, geo_data: dict = None, search_results: list = None) -> list[dict]:
    content = user_input
    
    if geo_data:
        content += f"\n\n[DATI GEOLOCATION AUTOMATICI]:\n{geo_data}"
    
    if search_results:
        content += "\n\n[RISULTATI RICERCA OSINT]:\n"
        for r in search_results[:3]:
            content += f"- {r.get('title', '')}: {r.get('snippet', '')[:200]}\n"
    
    return [{"role": "user", "content": content}]

def build_lookup_links(ioc: str, ioc_type: str) -> dict:
    """
    Genera i link di lookup per un IOC dato il suo tipo.
    """
    links = {}
    if ioc_type == "ip":
        links["VirusTotal"] = OSINT_LOOKUP_URLS["virustotal_ip"].format(value=ioc)
        links["AbuseIPDB"] = OSINT_LOOKUP_URLS["abuseipdb"].format(value=ioc)
        links["Shodan"] = OSINT_LOOKUP_URLS["shodan"].format(value=ioc)
        links["OTX AlienVault"] = OSINT_LOOKUP_URLS["otx"].format(value=ioc)
    elif ioc_type == "domain":
        links["VirusTotal"] = OSINT_LOOKUP_URLS["virustotal_domain"].format(value=ioc)
        links["URLScan.io"] = OSINT_LOOKUP_URLS["urlscan"].format(value=ioc)
        links["ThreatFox"] = OSINT_LOOKUP_URLS["threatfox"].format(value=ioc)
    elif ioc_type in ("md5", "sha1", "sha256"):
        links["VirusTotal"] = OSINT_LOOKUP_URLS["virustotal_hash"].format(value=ioc)
        links["ThreatFox"] = OSINT_LOOKUP_URLS["threatfox"].format(value=ioc)
    return links

def should_handle(query: str) -> float:
    query_lower = query.lower()
    score = 0.0
    for kw in OSINT_KEYWORDS:
        if kw in query_lower:
            score += 0.15
    import re
    if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', query):
        score += 0.4
    if re.search(r'\b[a-fA-F0-9]{32,64}\b', query):
        score += 0.4
    return min(score, 1.0)
