import os
from dotenv import load_dotenv

load_dotenv()

def get_scope() -> list:
    """Legge i domini autorizzati dal .env"""
    raw = os.getenv("TARGET_SCOPE", "")
    return [d.strip() for d in raw.split(",") if d.strip()]

def is_in_scope(target: str) -> bool:
    """Verifica che il target sia nella allowlist"""
    scope = get_scope()
    if not scope:
        return True  # nessuna restrizione se scope vuoto
    for allowed in scope:
        if target == allowed or target.endswith(f".{allowed}"):
            return True
    return False

def enforce_scope(target: str) -> None:
    """Blocca l'esecuzione se il target è fuori scope"""
    if not is_in_scope(target):
        scope = get_scope()
        raise ValueError(
            f"[!] TARGET FUORI SCOPE: '{target}' non è nella allowlist.\n"
            f"    Domini autorizzati: {', '.join(scope)}\n"
            f"    Aggiorna TARGET_SCOPE nel file .env per aggiungere nuovi target."
        )
    print(f"[✓] Scope check OK: '{target}' autorizzato")
