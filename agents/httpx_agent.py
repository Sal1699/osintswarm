import subprocess
import json

def httpx_agent(subdomains: list) -> dict:
    print(f"[*] httpx agent — probing {len(subdomains)} sottodomini...")

    if not subdomains:
        print("[-] Nessun sottodominio da testare")
        return {"agent": "httpx", "alive": [], "count": 0}

    targets = "\n".join(subdomains)

    try:
        result = subprocess.run(
            [
                "httpx-toolkit",
                "-silent",
                "-json",
                "-status-code",
                "-title",
                "-tech-detect",
                "-web-server",
                "-timeout", "10"
            ],
            input=targets,
            capture_output=True,
            text=True,
            timeout=180
        )

        alive = []
        for line in result.stdout.splitlines():
            if line.strip():
                try:
                    alive.append(json.loads(line))
                except Exception:
                    pass

        print(f"[+] httpx: {len(alive)} host attivi su {len(subdomains)} testati")
        return {
            "agent": "httpx",
            "alive": alive,
            "count": len(alive)
        }

    except FileNotFoundError:
        return {"agent": "httpx", "error": "httpx-toolkit non trovato nel PATH"}
    except Exception as e:
        return {"agent": "httpx", "error": str(e)}
