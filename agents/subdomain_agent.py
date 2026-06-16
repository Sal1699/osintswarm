import json
from tools.docker_runner import run_docker_tool

def subdomain_agent(target: str) -> dict:
    print(f"[*] Subdomain agent su {target}...")
    raw = run_docker_tool(
        image="projectdiscovery/subfinder:latest",
        args=["-d", target, "-silent"],
        timeout=120
    )
    subdomains = [line.strip() for line in raw.splitlines() if line.strip()]
    print(f"[+] Trovati {len(subdomains)} sottodomini")
    return {"agent": "subdomain", "target": target, "results": subdomains}
