import subprocess
import json

def run_docker_tool(image: str, args: list, timeout: int = 60) -> str:
    cmd = [
        "docker", "run", "--rm",
        "--network", "host",
        "--memory", "512m",
        image
    ] + args

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout if result.returncode == 0 else result.stderr
    except subprocess.TimeoutExpired:
        return f"ERRORE: timeout dopo {timeout}s"
    except Exception as e:
        return f"ERRORE: {str(e)}"
