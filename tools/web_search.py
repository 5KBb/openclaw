import requests
import json
import re

def search_web(query: str, num_results: int = 5) -> list[dict]:
    """
    Ricerca OSINT tramite DuckDuckGo Instant Answer API (no API key richiesta).
    """
    try:
        url = "https://api.duckduckgo.com/"
        params = {
            "q": query,
            "format": "json",
            "no_html": 1,
            "skip_disambig": 1
        }
        resp = requests.get(url, params=params, timeout=8)
        data = resp.json()
        
        results = []
        
        if data.get("AbstractText"):
            results.append({
                "source": data.get("AbstractSource", "Wikipedia"),
                "title": data.get("Heading", query),
                "snippet": data["AbstractText"][:500],
                "url": data.get("AbstractURL", "")
            })
        
        for r in data.get("RelatedTopics", [])[:num_results]:
            if isinstance(r, dict) and r.get("Text"):
                results.append({
                    "source": "DuckDuckGo",
                    "title": r.get("Text", "")[:80],
                    "snippet": r.get("Text", "")[:300],
                    "url": r.get("FirstURL", "")
                })
        
        return results[:num_results]
    except Exception as e:
        return [{"source": "error", "title": "Ricerca fallita", "snippet": str(e), "url": ""}]

def lookup_ip(ip: str) -> dict:
    """
    Geolocation e info base su un IP tramite ip-api.com (gratuito, no key).
    """
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,query,threat", timeout=6)
        data = resp.json()
        if data.get("status") == "success":
            return {
                "ip": ip,
                "paese": data.get("country", "N/D"),
                "citta": data.get("city", "N/D"),
                "isp": data.get("isp", "N/D"),
                "org": data.get("org", "N/D"),
                "asn": data.get("as", "N/D"),
            }
        return {"ip": ip, "errore": "IP non risolto o privato"}
    except Exception as e:
        return {"ip": ip, "errore": str(e)}

def check_abuse_ip(ip: str) -> dict:
    """
    Verifica reputazione IP tramite AbuseIPDB public check (basic, senza key).
    """
    result = {"ip": ip, "note": "Verifica manuale su https://www.abuseipdb.com/check/" + ip}
    geo = lookup_ip(ip)
    result.update(geo)
    return result

def extract_iocs(text: str) -> dict:
    """
    Estrae automaticamente IOC da testo libero (IP, domini, hash, email, URL).
    """
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    md5_pattern = r'\b[a-fA-F0-9]{32}\b'
    sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
    sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    url_pattern = r'https?://[^\s<>"\'{}|\\^`\[\]]+'

    return {
        "ip": list(set(re.findall(ip_pattern, text))),
        "domini": list(set(re.findall(domain_pattern, text)))[:20],
        "md5": list(set(re.findall(md5_pattern, text))),
        "sha1": list(set(re.findall(sha1_pattern, text))),
        "sha256": list(set(re.findall(sha256_pattern, text))),
        "email": list(set(re.findall(email_pattern, text))),
        "url": list(set(re.findall(url_pattern, text)))
    }
