import subprocess

def fingerprint_agent(target: str) -> dict:
    print(f"[*] Fingerprint agent su {target}...")
    try:
        result = subprocess.run(
            ["whatweb", f"http://{target}", "--color=never"],
            capture_output=True, text=True, timeout=60
        )
        raw = result.stdout if result.returncode == 0 else result.stderr
        print(f"[+] Fingerprint completato")
        return {"agent": "fingerprint", "target": target, "raw": raw[:2000]}
    except Exception as e:
        return {"agent": "fingerprint", "target": target, "error": str(e)}
