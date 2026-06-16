import subprocess
import json
import os

def ffuf_agent(target: str) -> dict:
    print(f"[*] ffuf agent — directory bruteforce {target}...")
    wordlist = "/usr/share/wordlists/dirb/common.txt"
    if not os.path.exists(wordlist):
        wordlist = "/usr/share/dirb/wordlists/common.txt"
    if not os.path.exists(wordlist):
        return {"agent": "ffuf", "error": "Wordlist non trovata"}
    try:
        result = subprocess.run(
            ["ffuf", "-u", f"http://{target}/FUZZ",
             "-w", wordlist,
             "-mc", "200,201,301,302,403",
             "-o", "/tmp/ffuf_out.json",
             "-of", "json",
             "-t", "50", "-timeout", "5",
             "-s"],
            capture_output=True, text=True, timeout=180
        )
        found = []
        try:
            with open("/tmp/ffuf_out.json") as f:
                data = json.load(f)
                for r in data.get("results", []):
                    found.append({
                        "url": r.get("url"),
                        "status": r.get("status"),
                        "length": r.get("length")
                    })
        except Exception:
            pass
        print(f"[+] ffuf: {len(found)} path trovati")
        return {"agent": "ffuf", "found": found, "count": len(found)}
    except Exception as e:
        return {"agent": "ffuf", "error": str(e)}
