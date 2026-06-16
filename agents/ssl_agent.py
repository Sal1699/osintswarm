import subprocess

def ssl_agent(target: str) -> dict:
    print(f"[*] SSL agent — analisi {target}...")
    try:
        result = subprocess.run(
            ["sslscan", "--no-colour", target],
            capture_output=True, text=True, timeout=90
        )
        output = result.stdout
        issues = []
        if "SSLv2" in output or "SSLv3" in output:
            issues.append("Protocolli SSL obsoleti abilitati")
        if "TLSv1.0" in output:
            issues.append("TLS 1.0 abilitato (deprecato)")
        if "TLSv1.1" in output:
            issues.append("TLS 1.1 abilitato (deprecato)")
        if "self-signed" in output.lower():
            issues.append("Certificato self-signed")
        if "expired" in output.lower():
            issues.append("Certificato scaduto")
        print(f"[+] SSL: {len(issues)} problemi trovati")
        return {"agent": "ssl", "issues": issues, "raw": output[:2000]}
    except Exception as e:
        return {"agent": "ssl", "error": str(e)}
