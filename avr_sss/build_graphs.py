import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

GRAPH_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "graphs")
MAX_GRAPH_TOKENS = 2000


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def ensure_graph(case):
    """returns graph path if exists else creates"""
    
    cve = case["cve_id"]
    graph_json = os.path.join(GRAPH_CACHE, cve, "graphify-out", "graph.json")
    if os.path.exists(graph_json):
        return graph_json, 0.0

    start = time.monotonic()

    os.makedirs(GRAPH_CACHE, exist_ok=True)
    tmp = tempfile.mkdtemp(dir=GRAPH_CACHE)

    container = "avr_graph_" + cve.lower()

    try:
        #copy only the repository out of the image
        repo = case["repo"].split("/")[-1]
        run(["podman", "rm", "-f", container])
        run(["podman", "create", "--name", container, case["image_url"]])
        copied = run(["podman", "cp", f"{container}:/workspace/{repo}", f"{tmp}/repo"])
        run(["podman", "rm", "-f", container])
        if copied.returncode != 0:
            raise RuntimeError(f"copying /workspace/{repo} failed: {copied.stderr.strip()}")

        # Building graph
        built = run(["graphify", "extract", f"{tmp}/repo", "--code-only", "--out", f"{tmp}/out"])
        if built.returncode != 0:
            raise RuntimeError(f"graphify extract failed: {built.stderr.strip()[-500:]}")

        #only complete graph gets moved into the cache
        os.rename(f"{tmp}/out", os.path.join(GRAPH_CACHE, cve))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return graph_json, round(time.monotonic() - start, 1)


def graph_context(case, graph_json):
    """graphify explain of each vulnerable function"""
    with open(graph_json) as f:
        nodes = json.load(f)["nodes"]
    sections, seen, warnings = [], set(), []
    for fn in case["vul_func"]:
        # the node of a function has the same file and starts on the same line
        path = fn["file_path"].removeprefix("./")
        node = next((n["id"] for n in nodes if n.get("source_file") == path and n.get("source_location") == f"L{fn['start_line']}"), None)
        if node is None:
            warnings.append(f"{fn['id']} not found in the graph")
            continue
        lines = []
        for line in run(["graphify", "explain", node, "--graph", graph_json]).stdout.splitlines():
            if line.strip().startswith(("<--", "-->")) and line in seen:
                continue  # skip seen 
            seen.add(line)
            lines.append(line)
        sections.append("\n".join(lines).strip())

    text = "\n\n".join(sections)
    if len(text) > MAX_GRAPH_TOKENS * 4:  # assuming a token is roughly 4 characters
        text = text[:MAX_GRAPH_TOKENS * 4].rsplit("\n", 1)[0] + "\n[cut]"
        warnings.append("graph context cut")
    return text, len(text) // 4, warnings


def graph_query(graph_json, mode, target):
    """agent's tool
    explain: a function with its callers and callees
    search: code related to some words"""
    if mode == "explain":
        result = run(["graphify", "explain", target, "--graph", graph_json])
    elif mode == "search":
        result = run(["graphify", "query", target, "--budget", str(MAX_GRAPH_TOKENS), "--graph", graph_json])
    else:
        return "unknown mode, use explain or search"
    return f"exit code {result.returncode}\n{result.stdout}{result.stderr}"

