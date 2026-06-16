# OSINTSwarm 🕵️

Multi-agent OSINT framework powered by LangGraph and local LLM (Ollama).

## Features
- **Subdomain enumeration** via Subfinder
- **Active probing** via httpx-toolkit
- **Shodan** host intelligence
- **Web fingerprinting** via WhatWeb
- **Email harvesting** via theHarvester
- **AI-generated report** via Ollama (llama3.2)
- **Scope enforcement** with domain allowlist
- **PDF + Markdown** report export

## Stack
Python · LangGraph · Ollama · Docker · Subfinder · httpx-toolkit · WhatWeb

## Usage
```bash
python3 main.py scanme.nmap.org
```

## Setup
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # add your Shodan API key
```

## Author
Salvatore — Penetration Tester & Cybersecurity Consultant
