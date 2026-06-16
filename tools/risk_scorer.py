def calculate_risk_score(state: dict) -> dict:
    """Calcola risk score basato sui risultati degli agenti."""
    score = 0
    factors = []

    for result in state.get("results", []):
        agent = result.get("agent", "")

        # Porte aperte
        if agent == "nmap":
            port_count = sum(
                r.get("open_count", 0)
                for r in result.get("results", [])
            )
            if port_count > 10:
                score += 30
                factors.append(f"Alto numero porte aperte ({port_count})")
            elif port_count > 5:
                score += 15
                factors.append(f"Porte aperte rilevate ({port_count})")

        # CVE trovati
        if agent == "cve_lookup":
            total = result.get("total_cves", 0)
            critical = sum(
                1 for f in result.get("findings", [])
                for c in f.get("cves", [])
                if c.get("severity") in ("CRITICAL", "HIGH")
            )
            if critical > 0:
                score += 40
                factors.append(f"{critical} CVE CRITICAL/HIGH trovati")
            elif total > 0:
                score += 20
                factors.append(f"{total} CVE identificati")

        # Sottodomini esposti
        if agent == "httpx":
            alive = result.get("count", 0)
            if alive > 5:
                score += 20
                factors.append(f"{alive} sottodomini attivi esposti")



        # Rate limiting
        if agent == "ratelimit":
            vuln_count = result.get("vulnerable_endpoints", 0)
            if vuln_count > 3:
                score += 35
                factors.append(f"Rate limiting assente su {vuln_count} endpoint critici")
            elif vuln_count > 0:
                score += 20
                factors.append(f"Rate limiting assente su {vuln_count} endpoint")

        # JS secrets
        if agent == "js_analyzer":
            critical = result.get("critical_count", 0)
            if critical > 0:
                score += 40
                factors.append(f"Segreti critici esposti in file JS ({critical})")

        # CORS
        if agent == "cors":
            critical = result.get("critical", 0)
            if critical > 0:
                score += 35
                factors.append(f"CORS misconfiguration critica ({critical})")

        # Banking
        if agent == "banking_web":
            critical = result.get("critical", 0)
            high = result.get("high", 0)
            if critical > 0:
                score += 45
                factors.append(f"Banking vuln CRITICAL: {critical}")
            elif high > 0:
                score += 25
                factors.append(f"Banking vuln HIGH: {high}")

        # Headers mancanti
        if agent == "headers":
            missing = len(result.get("missing_security_headers", []))
            if missing >= 4:
                score += 20
                factors.append(f"{missing} security header mancanti")

        # SSL issues
        if agent == "ssl":
            issues = len(result.get("issues", []))
            if issues > 0:
                score += 15
                factors.append(f"{issues} problemi SSL/TLS")

        # Shodan findings
        if agent == "shodan":
            vulns = result.get("vulns", [])
            if vulns:
                score += 30
                factors.append(f"Shodan: {len(vulns)} vulnerabilità note")

    # Calcola livello
    if score >= 70:
        level = "CRITICAL"
        color = "🔴"
    elif score >= 50:
        level = "HIGH"
        color = "🟠"
    elif score >= 30:
        level = "MEDIUM"
        color = "🟡"
    else:
        level = "LOW"
        color = "🟢"

    return {
        "score": min(score, 100),
        "level": level,
        "color": color,
        "factors": factors
    }

# OWASP Top 10 mapping
OWASP_MAPPING = {
    "sql": "A03:2021 - Injection",
    "xss": "A03:2021 - Injection",
    "php": "A06:2021 - Vulnerable Components",
    "apache": "A06:2021 - Vulnerable Components",
    "mysql": "A06:2021 - Vulnerable Components",
    "auth": "A07:2021 - Identification and Authentication Failures",
    "ssl": "A02:2021 - Cryptographic Failures",
    "tls": "A02:2021 - Cryptographic Failures",
    "open redirect": "A01:2021 - Broken Access Control",
}

def map_owasp(findings_text: str) -> list:
    """Mappa i finding sulle categorie OWASP Top 10."""
    mapped = set()
    text_lower = findings_text.lower()
    for keyword, category in OWASP_MAPPING.items():
        if keyword in text_lower:
            mapped.add(category)
    return sorted(list(mapped))

def score_iot_ot(result: dict) -> tuple:
    """Calcola score aggiuntivo per finding IoT/OT."""
    score = 0
    factors = []

    ot_devices = result.get("ot_devices", [])
    if ot_devices:
        score += 50
        factors.append(f"Dispositivi OT esposti: {len(ot_devices)}")

    protocols = [p for p in result.get("protocols", [])
                if p.get("status") == "ESPOSTO"]
    if protocols:
        score += 40
        factors.append(f"Protocolli OT raggiungibili: {len(protocols)}")

    vulns = result.get("vulnerabilities", [])
    for v in vulns:
        if v.get("severity") == "HIGH":
            score += 30
            factors.append(v.get("description", ""))

    snmp = [v for v in vulns if "SNMP" in v.get("type", "")]
    if snmp:
        score += 25
        factors.append("SNMP con community string di default")

    return score, factors
