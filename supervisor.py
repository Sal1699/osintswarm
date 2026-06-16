import os
from dotenv import load_dotenv
from langgraph.graph import StateGraph, END
from langchain_ollama import ChatOllama
from agents.subdomain_agent import subdomain_agent
from agents.shodan_agent import shodan_agent
from agents.fingerprint_agent import fingerprint_agent
from agents.email_agent import email_agent
from typing import TypedDict, Annotated
import operator

load_dotenv()

class OSINTState(TypedDict):
    target: str
    results: Annotated[list, operator.add]
    summary: str

def build_graph():
    llm = ChatOllama(
        model=os.getenv("OLLAMA_MODEL", "llama3.2:3b"),
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        temperature=0
    )

    def run_subdomain(state):
        return {"results": [subdomain_agent(state["target"])]}

    def run_shodan(state):
        return {"results": [shodan_agent(state["target"])]}

    def run_fingerprint(state):
        return {"results": [fingerprint_agent(state["target"])]}

    def run_email(state):
        return {"results": [email_agent(state["target"])]}

    def aggregate(state):
        print("[*] Aggregazione risultati e generazione summary...")
        all_data = "\n\n".join(str(r) for r in state["results"])
        prompt = f"""Sei un analista OSINT senior. Analizza questi dati raccolti su {state['target']} e produci un report con:

1. ATTACK SURFACE OVERVIEW
2. FINDING PRINCIPALI (porte aperte, tecnologie, email)
3. RISCHI IDENTIFICATI
4. RACCOMANDAZIONI

Dati raccolti:
{all_data[:3000]}

Rispondi in italiano, in modo conciso e professionale."""

        summary = llm.invoke(prompt).content
        return {"summary": summary}

    graph = StateGraph(OSINTState)
    graph.add_node("subdomain", run_subdomain)
    graph.add_node("shodan", run_shodan)
    graph.add_node("fingerprint", run_fingerprint)
    graph.add_node("email", run_email)
    graph.add_node("aggregate", aggregate)

    graph.set_entry_point("subdomain")
    graph.add_edge("subdomain", "shodan")
    graph.add_edge("shodan", "fingerprint")
    graph.add_edge("fingerprint", "email")
    graph.add_edge("email", "aggregate")
    graph.add_edge("aggregate", END)

    return graph.compile()
