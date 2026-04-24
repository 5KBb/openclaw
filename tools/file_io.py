import os
import json
from datetime import datetime

REPORTS_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'reports')
os.makedirs(REPORTS_DIR, exist_ok=True)

def save_report(title: str, content: str, report_type: str = "general") -> str:
    """
    Salva un report in formato .md nella cartella reports/.
    Restituisce il path del file creato.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_title = "".join(c if c.isalnum() or c in "-_" else "_" for c in title)[:40]
    filename = f"{timestamp}_{report_type}_{safe_title}.md"
    filepath = os.path.join(REPORTS_DIR, filename)
    
    header = f"# {title}\n\n"
    header += f"**Tipo:** {report_type}  \n"
    header += f"**Generato:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  \n"
    header += f"**Agente:** OPENCLAW SOC Agent  \n\n---\n\n"
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(header + content)
    
    return filepath

def list_reports() -> list[dict]:
    """
    Elenca tutti i report salvati.
    """
    reports = []
    for fname in sorted(os.listdir(REPORTS_DIR), reverse=True):
        if fname.endswith('.md'):
            fpath = os.path.join(REPORTS_DIR, fname)
            stat = os.stat(fpath)
            reports.append({
                "filename": fname,
                "path": fpath,
                "size_kb": round(stat.st_size / 1024, 1),
                "modified": datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M')
            })
    return reports[:50]

def read_report(filename: str) -> str:
    """
    Legge il contenuto di un report.
    """
    filepath = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(filepath):
        return "Report non trovato."
    with open(filepath, 'r', encoding='utf-8') as f:
        return f.read()

def parse_log_file(filepath: str) -> list[str]:
    """
    Legge un file di log e restituisce le righe come lista.
    """
    if not os.path.exists(filepath):
        return [f"File non trovato: {filepath}"]
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()
    return [l.rstrip() for l in lines if l.strip()]

def save_ioc_list(iocs: list[str], label: str = "ioc_list") -> str:
    """
    Salva una lista di IOC in un file .txt timestampato.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{timestamp}_{label}.txt"
    filepath = os.path.join(REPORTS_DIR, filename)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write("\n".join(iocs))
    return filepath
