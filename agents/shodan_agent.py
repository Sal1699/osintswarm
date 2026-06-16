import shodan
import os
from dotenv import load_dotenv

load_dotenv()

def shodan_agent(target: str) -> dict:
    print(f"[*] Shodan agent su {target}...")
    api = shodan.Shodan(os.getenv("SHODAN_API_KEY"))
    try:
        info = api.host(target)
        result = {
            "agent": "shodan",
            "ip": info.get("ip_str"),
            "ports": info.get("ports", []),
            "org": info.get("org"),
            "country": info.get("country_name"),
            "vulns": list(info.get("vulns", {}).keys())
        }
        print(f"[+] Shodan: {len(result['ports'])} porte trovate")
        return result
    except shodan.APIError as e:
        print(f"[-] Shodan error: {e}")
        return {"agent": "shodan", "error": str(e)}
