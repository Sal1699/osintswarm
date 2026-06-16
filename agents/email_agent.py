from tools.docker_runner import run_docker_tool

def email_agent(target: str) -> dict:
    print(f"[*] Email agent su {target}...")
    raw = run_docker_tool(
        image="kalilinux/kali-rolling",
        args=["theHarvester", "-d", target, "-b", "bing", "-l", "50"],
        timeout=120
    )
    return {"agent": "email", "target": target, "raw": raw[:2000]}
