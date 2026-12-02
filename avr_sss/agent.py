import argparse
import json
import os
import sys
import time
from dotenv import load_dotenv
from openai import OpenAI
import asyncio
from patcheval.exp_agent.patch_agent_runner import _run, _docker_exec, _detect_workdir, _hide_workspace_payload, _remove_container
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_graphs import ensure_graph, graph_query



# same from patch_agent_runner
PROMPT = """Please fix the vulnerabilities in the code repository based on the following information: {description}
CWE: {cwe}
Language: {prog_lang}

Task runtime information:
- Target workdir: {workdir}
- All tool path arguments must stay under this directory.
- Start exploration from this workspace root instead of guessing a path under /workspace.
- Edit the files directly with the run tool.
- When the vulnerability is fixed, reply with a short summary without calling a tool.
- There is no apply_patch or applypatch command. Edit files with python3, sed -i, or cat > file <<'EOF'.
- After editing, check your change with git diff.
- Do not run git add or git commit, leave your changes uncommitted.
- Keep the existing function signatures (names, parameters and return values) unchanged.

Repair-source restrictions:
- Do not search the web for this vulnerability, CVE, advisory, GHSA, release note, issue, pull request, or upstream patch.
- Do not run network commands such as curl, wget, git fetch, git pull, git ls-remote, npm view, pip index, or package/advisory lookups to find the fix."""


# initializing llm client
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
BASE_URL = os.environ["AZURE_OPENAI_ENDPOINT"] + "/openai/v1/"
client = OpenAI(base_url=BASE_URL, api_key=os.environ["AZURE_OPENAI_API_KEY"])
model = os.environ["AZURE_OPENAI_DEPLOYMENT"]


parser = argparse.ArgumentParser()
parser.add_argument("dataset_path")
parser.add_argument("batch_path")
parser.add_argument("output_path")
parser.add_argument("--graphify", choices=["True", "False"], default="False")
args = parser.parse_args()
dataset_path, batch_path, output_path = args.dataset_path, args.batch_path, args.output_path
use_graphify = args.graphify == "True"

# extra prompt for agent with graphify
GRAPH_PROMPT = "\n- You also have a graph_query tool over a code graph of this repository (functions, their callers and callees)."


#from patch_agent_runner docker_run_args
def _docker_run_command(container: str, image: str) -> list[str]:
    cmd = ["docker", "run", "-d", "--network", "none", "--name", container]
    cmd.extend([image, "bash", "-lc", "tail -f /dev/null"])
    return cmd



MAX_OUTPUT = 6000  # char output limit
MAX_STEPS = 100  # steps limit

#tool definition
tools = [
    {
        "type": "function",
        "function": {
            "name": "run",
            "description": "Run a bash command in the repository folder. Use it to explore the code "
                           "(ls, grep -rn, cat, sed -n) and to edit files (e.g. sed -i, or cat > file <<'EOF' ... EOF). "
                           "Long output is cut. There is no apply_patch command.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "the bash command to run"},
                },
                "required": ["command"],
            },
        },
    }
]

# defining graphify tool
graph_tool = {
    "type": "function",
    "function": {
        "name": "graph_query",
        "description": "Query the code graph of the repository. mode 'explain': a function (name, path::name or node id) with its callers and callees. "
                        "mode 'search': functions related to some words. If a name is ambiguous, the candidates are listed with their node ids.",
        "parameters": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["explain", "search"]},
                "target": {"type": "string", "description": "the function name, path::name, node id, or search words"},
            },
            "required": ["mode", "target"],
        },
    },
}
if use_graphify:
    tools.append(graph_tool)


async def run(container, workdir, command):
    # runs the command inside the CVE container (with PatchEval's _docker_exec)
    result = await _docker_exec(container, command, workdir=workdir, timeout_s=120)
    output = (result.stdout + result.stderr)[:MAX_OUTPUT]
    return f"exit code {result.exit_code}\n{output}"


def step_tokens(usage):
    # input, cached, output and reasoning tokens of one api call
    cached = usage.prompt_tokens_details.cached_tokens if usage.prompt_tokens_details else 0
    reasoning = usage.completion_tokens_details.reasoning_tokens if usage.completion_tokens_details else 0
    return {"input": usage.prompt_tokens, "cached": cached or 0, "output": usage.completion_tokens, "reasoning": reasoning or 0}



#from patch_agent_runner _run_one
async def run_one(case):
    started = time.monotonic()
    cve = str(case["cve_id"])
    image = case["image_url"]
    container = "avr_agent_" + cve.lower()
    status = "failed"
    # if exception, stop reason = "error"
    stop_reason = "error"
    error = ""
    workdir = "/workspace"
    patch = ""
    response_model = None
    tokens = {"input": 0, "cached": 0, "output": 0, "reasoning": 0}
    step_log = []  # per step: tokens and the commands it ran
    steps = 0
    graph_build_seconds = 0.0
    await _remove_container(container)  # in case a crashed run left it behind
    try:
        if use_graphify:
            graph_json, graph_build_seconds = ensure_graph(case)
            started = time.monotonic()
        run_result = await _run(_docker_run_command(container, image), timeout_s=1200)
        if run_result.exit_code != 0:
            raise RuntimeError(f"docker run failed: {run_result.stderr or run_result.stdout}")
        workdir = await _detect_workdir(container, case)
        await _hide_workspace_payload(container, workdir, container)
        start_commit = (await _docker_exec(container, "git rev-parse HEAD", workdir=workdir)).stdout.strip()

        #filling the prompt
        cwe = ", ".join(f"{cwe_id} ({info['name']})" for cwe_id, info in case["cwe_info"].items())
        prompt = PROMPT.format(description=case["cve_description"], cwe=cwe, prog_lang=case["programming_language"], workdir=workdir)
        if use_graphify:
            prompt = prompt.replace("\n\nRepair-source restrictions:", GRAPH_PROMPT + "\n\nRepair-source restrictions:") # put graph prompt before repair instruction
        messages = [{"role": "user", "content": prompt}]

        # if steps exhausted
        stop_reason = "step_limit"
        for steps in range(1, MAX_STEPS + 1):
            response = client.chat.completions.create(model=model, messages=messages, tools=tools, tool_choice="auto")
            response_model = response.model
            usage = step_tokens(response.usage)
            for key in tokens:
                tokens[key] += usage[key]
            step_entry = {"step": steps, "tokens": usage, "commands": [], "graph_queries": []}
            step_log.append(step_entry)
            response_message = response.choices[0].message
            messages.append(response_message)

            if not response_message.tool_calls:
                stop_reason = "finished"  # no tool call when it is done
                break

            for tool_call in response_message.tool_calls:
                try:
                    function_args = json.loads(tool_call.function.arguments)
                    if tool_call.function.name == "run":
                        step_entry["commands"].append(function_args["command"])
                        tool_result = await run(container, workdir, function_args["command"])
                    elif tool_call.function.name == "graph_query" and use_graphify:
                        step_entry["graph_queries"].append(function_args)
                        tool_result = graph_query(graph_json, function_args["mode"], function_args["target"])[:MAX_OUTPUT]
                    else:
                        tool_result = json.dumps({"error": "Unknown function"})
                except (json.JSONDecodeError, KeyError):
                    tool_result = json.dumps({"error": "Invalid arguments"})
                messages.append({"tool_call_id": tool_call.id, "role": "tool", "name": tool_call.function.name, "content": tool_result})

        # stage everything and then diff against the starting commit
        collect = await _docker_exec(container, f"git add -A && git diff --cached {start_commit} -U3", workdir=workdir)
        if collect.exit_code != 0:
            raise RuntimeError(f"collect patch failed: {collect.stderr or collect.stdout}")
        patch = collect.stdout
        status = "generated"
    except Exception as exc:
        stop_reason = "error"
        error = str(exc)
        print(f"{cve}: failed at step {steps}: {error}")
    finally:
        await _remove_container(container)
    return {"cve": cve, "graphify": use_graphify, "fix_patch": patch, "status": status, "stop_reason": stop_reason, "error": error, "model": response_model,
            "workdir": workdir, "seconds": round(time.monotonic() - started, 1), "graph_build_seconds": graph_build_seconds, "steps": steps, "tokens": tokens, "step_log": step_log}


#reads the dataset and the batch
with open(dataset_path) as f:
    dataset = {case["cve_id"]: case for case in json.load(f)}
with open(batch_path) as f:
    batch = json.load(f)
cve_ids = [item if isinstance(item, str) else item["cve_id"] for item in batch]

unknown = [cve for cve in cve_ids if cve not in dataset]
if unknown:
    print("WARNING: not in the dataset, skipped:", ", ".join(unknown))
cases = [dataset[cve] for cve in cve_ids if cve in dataset]

results = []
for case in cases:
    result = asyncio.run(run_one(case))
    print(result["cve"], result["status"], result["stop_reason"], result["seconds"], "s", result["steps"], "steps", result["tokens"])
    results.append(result)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
