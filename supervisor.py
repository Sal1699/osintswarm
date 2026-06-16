import os
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dotenv import load_dotenv
from langgraph.graph import StateGraph, END
from langchain_ollama import ChatOllama
from agents.subdomain_agent import subdomain_agent
from agents.shodan_agent import shodan_agent
from agents.fingerprint_agent import fingerprint_agent
from agents.email_agent import email_agent
from agents.httpx_agent import httpx_agent
from agents.nmap_agent import nmap_agent
from agents.cve_agent import cve_agent
from agents.nuclei_agent import nuclei_agent
from agents.ssl_agent import ssl_agent
from agents.header_agent import header_agent
from agents.ffuf_agent import ffuf_agent
from agents.dns_agent import dns_agent
from agents.wayback_agent import wayback_agent
from agents.social_agent import social_agent
from agents.screenshot_agent import screenshot_agent
from agents.iot_agent import iot_agent
from agents.cloud_agent import cloud_agent
from agents.banking_agent import banking_agent
from agents.js_analyzer import js_analyzer
from agents.cors_agent import cors_agent
from agents.takeover_agent import takeover_agent
from agents.crt_agent import crt_agent
from agents.ratelimit_agent import ratelimit_agent
from agents.mfa_agent import mfa_agent
from agents.business_logic_agent import business_logic_agent
from tools.risk_scorer import calculate_risk_score, map_owasp
from tools.dashboard import generate_dashboard
from tools.cve_correlator import correlate_all_findings
from typing import TypedDict, Annotated
import operator

load_dotenv()

class OSINTState(TypedDict):
    target: str
    results: Annotated[list, operator.add]
    summary: str
    subdomains: list
    alive_hosts: list
    technologies: list
    risk: dict
    emails: list
    cve_correlations: dict

def build_graph(logger: logging.Logger = None):
    if not logger:
        logger = logging.getLogger("osintswarm")

    llm = ChatOllama(
        model=os.getenv("OLLAMA_MODEL", "llama3.2:3b"),
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        temperature=0
    )

    def run_subdomain(state):
        logger.info("Subdomain agent...")
        result = subdomain_agent(state["target"])
        return {"results": [result], "subdomains": result.get("results", [])}

    def run_crt(state):
        logger.info("Certificate Transparency agent...")
        result = crt_agent(state["target"])
        ct_subs = result.get("subdomains", [])
        current = state.get("subdomains", [])
        merged = list(set(current + ct_subs))
        return {"results": [result], "subdomains": merged}

    def run_dns(state):
        logger.info("DNS agent...")
        result = dns_agent(state["target"])
        return {"results": [result]}

    def run_httpx(state):
        logger.info("httpx agent...")
        result = httpx_agent(state.get("subdomains", []))
        alive = result.get("alive", [])
        techs = [t for h in alive for t in h.get("tech", [])]
        return {"results": [result], "alive_hosts": alive, "technologies": techs}

    def run_nmap(state):
        logger.info("nmap agent...")
        result = nmap_agent(state.get("alive_hosts", []))
        return {"results": [result]}

    def run_shodan(state):
        logger.info("Shodan agent...")
        return {"results": [shodan_agent(state["target"])]}

    def run_fingerprint(state):
        logger.info("Fingerprint agent...")
        return {"results": [fingerprint_agent(state["target"])]}

    def run_email(state):
        logger.info("Email agent...")
        result = email_agent(state["target"])
        return {"results": [result]}

    def run_parallel_phase2(state):
        logger.info("Fase 2 parallela (14 agenti)...")
        target = state["target"]
        subdomains = state.get("subdomains", [])
        alive_hosts = state.get("alive_hosts", [])
        emails = state.get("emails", [])

        tasks = {
            "ssl": lambda: ssl_agent(target),
            "headers": lambda: header_agent(target),
            "ffuf": lambda: ffuf_agent(target),
            "js": lambda: js_analyzer(target),
            "cors": lambda: cors_agent(target),
            "ratelimit": lambda: ratelimit_agent(target),
            "mfa": lambda: mfa_agent(target),
            "business_logic": lambda: business_logic_agent(target),
            "cloud": lambda: cloud_agent(target, subdomains),
            "banking": lambda: banking_agent(target),
            "iot_ot": lambda: iot_agent(target),
            "wayback": lambda: wayback_agent(target),
            "social": lambda: social_agent(emails, target),
            "screenshot": lambda: screenshot_agent(alive_hosts, target),
        }

        results = []
        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = {executor.submit(fn): name for name, fn in tasks.items()}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    result = future.result(timeout=120)
                    results.append(result)
                    logger.info(f"[OK] {name} completato")
                except Exception as e:
                    logger.warning(f"[ERR] {name}: {e}")
                    results.append({"agent": name, "error": str(e)})

        return {"results": results}

    def run_parallel_phase3(state):
        logger.info("Fase 3 parallela (3 agenti)...")
        target = state["target"]
        subdomains = state.get("subdomains", [])
        technologies = state.get("technologies", [])

        tasks = {
            "nuclei": lambda: nuclei_agent(target),
            "cve": lambda: cve_agent(technologies),
            "takeover": lambda: takeover_agent(subdomains, target),
        }

        results = []
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {executor.submit(fn): name for name, fn in tasks.items()}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    result = future.result(timeout=180)
                    results.append(result)
                    logger.info(f"[OK] {name} completato")
                except Exception as e:
                    logger.warning(f"[ERR] {name}: {e}")
                    results.append({"agent": name, "error": str(e)})

        return {"results": results}

    def aggregate(state):
        logger.info("CVE correlation...")
        try:
            cve_correlations = correlate_all_findings(state["results"])
            logger.info(f"CVE: {len(cve_correlations)} finding correlati")
        except Exception as e:
            logger.warning(f"CVE error: {e}")
            cve_correlations = {}

        logger.info("Risk scoring...")
        risk = calculate_risk_score(state)
        owasp = map_owasp(str(state["results"]))
        logger.info(f"Risk: {risk['score']}/100 — {risk['level']}")
        logger.info("LLM summary...")

        all_data = "\n\n".join(str(r) for r in state["results"])
        prompt = f"""Sei un analista OSINT e penetration tester senior.
Analizza questi dati raccolti su {state['target']} e produci un report professionale con:

1. ATTACK SURFACE OVERVIEW (IT/Web/Cloud/Banking/IoT/OT)
2. FINDING PRINCIPALI con CVE specifici correlati
3. CLOUD SECURITY (bucket, credenziali, SSRF, takeover)
4. BANKING/WEB VULNERABILITIES (JWT, IDOR, CORS, session, API)
5. RISK SCORE: {risk['score']}/100 — {risk['level']} {risk['color']}
6. OWASP TOP 10: {', '.join(owasp) if owasp else 'N/A'}
7. VULNERABILITA IDENTIFICATE (web, app, network, IoT/OT)
8. REMEDIATION PRIORITIZZATA

Dati:
{all_data[:4000]}

Rispondi in italiano, professionale e conciso."""

        summary = llm.invoke(prompt).content
        logger.info("Dashboard HTML...")
        updated_state = {**state, "summary": summary, "risk": risk,
                        "cve_correlations": cve_correlations}
        try:
            generate_dashboard(state["target"], updated_state)
        except Exception as e:
            logger.warning(f"Dashboard error: {e}")

        return {"summary": summary, "risk": risk,
                "cve_correlations": cve_correlations}

    graph = StateGraph(OSINTState)
    graph.add_node("subdomain", run_subdomain)
    graph.add_node("crt", run_crt)
    graph.add_node("dns", run_dns)
    graph.add_node("httpx", run_httpx)
    graph.add_node("nmap", run_nmap)
    graph.add_node("shodan", run_shodan)
    graph.add_node("fingerprint", run_fingerprint)
    graph.add_node("email", run_email)
    graph.add_node("phase2", run_parallel_phase2)
    graph.add_node("phase3", run_parallel_phase3)
    graph.add_node("aggregate", aggregate)

    graph.set_entry_point("subdomain")
    graph.add_edge("subdomain", "crt")
    graph.add_edge("crt", "dns")
    graph.add_edge("dns", "httpx")
    graph.add_edge("httpx", "nmap")
    graph.add_edge("nmap", "shodan")
    graph.add_edge("shodan", "fingerprint")
    graph.add_edge("fingerprint", "email")
    graph.add_edge("email", "phase2")
    graph.add_edge("phase2", "phase3")
    graph.add_edge("phase3", "aggregate")
    graph.add_edge("aggregate", END)

    return graph.compile()
