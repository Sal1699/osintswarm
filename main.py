import os
import sys
from dotenv import load_dotenv
from supervisor import build_graph
from report import save_report
from tools.scope import enforce_scope, get_scope

load_dotenv()

def run(target: str):
    print(f"\n{'='*50}")
    print(f"  OSINTSwarm - Target: {target}")
    print(f"{'='*50}\n")

    # Scope enforcement — blocca se fuori allowlist
    enforce_scope(target)

    print(f"[i] Scope attivo: {', '.join(get_scope())}\n")

    graph = build_graph()
    final_state = graph.invoke({
        "target": target,
        "results": [],
        "summary": ""
    })

    print(f"\n{'='*50}")
    print("  SUMMARY")
    print(f"{'='*50}\n")
    print(final_state["summary"])

    save_report(target, final_state)

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.getenv("TARGET_SCOPE", "").split(",")[0].strip()
    run(target)
