import difflib
import json
import os
import re
import subprocess
import sys
import textwrap
import time
from dotenv import load_dotenv
from openai import OpenAI
import asyncio
from patcheval.exp_agent.patch_agent_runner import _run, _docker_exec, _detect_workdir, _hide_workspace_payload, _remove_container



# the same prompt as in patch_agent_runner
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
- Do not run git add or git commit; leave your changes uncommitted.
- Keep the existing function signatures (names, parameters and return values) unchanged.

Repair-source restrictions:
- Do not search the web for this vulnerability, CVE, advisory, GHSA, release note, issue, pull request, or upstream patch.
- Do not run network commands such as curl, wget, git fetch, git pull, git ls-remote, npm view, pip index, or package/advisory lookups to find the fix."""



# initializing llm client
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
BASE_URL = os.environ["AZURE_OPENAI_ENDPOINT"] + "/openai/v1/"
client = OpenAI(base_url=BASE_URL, api_key=os.environ["AZURE_OPENAI_API_KEY"])
model = os.environ["AZURE_OPENAI_DEPLOYMENT"]

dataset_path = sys.argv[1]
output_path = sys.argv[2]
cve_ids = sys.argv[3:]


#from patch_agent_runner docker_run_args
def _docker_run_command(container: str, image: str) -> list[str]:
    cmd = ["docker", "run", "-d", "--network", "none", "--name", container]
    cmd.extend([image, "bash", "-lc", "tail -f /dev/null"])
    return cmd




MAX_OUTPUT = 6000  # outut limit
MAX_STEPS = 40  # steps limit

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


async def run(container, workdir, command):
    # runs the command inside the CVE container (with PatchEval's _docker_exec)
    result = await _docker_exec(container, command, workdir=workdir, timeout_s=120)
    output = (result.stdout + result.stderr)[:MAX_OUTPUT]
    return f"exit code {result.exit_code}\n{output}"





#from patch_agent_runner _run_one
async def run_one(case):
    started = time.monotonic()
    cve = str(case["cve_id"])
    image = case["image_url"]
    container = "avr_agent_" + cve.lower()
    status = "failed"
    error = ""
    workdir = "/workspace"
    patch = ""
    tokens = {"input": 0, "output": 0}
    steps = 0
    commands = []
    await _remove_container(container)  # in case a crashed run left it behind
    try:
        run_result = await _run(_docker_run_command(container, image), timeout_s=1200)
        if run_result.exit_code != 0:
            raise RuntimeError(f"docker run failed: {run_result.stderr or run_result.stdout}")
        workdir = await _detect_workdir(container, case)
        await _hide_workspace_payload(container, workdir, container)
        start_commit = (await _docker_exec(container, "git rev-parse HEAD", workdir=workdir)).stdout.strip()

        #agent loop will be here
        #filling the prompt
        cwe = ", ".join(f"{cwe_id} ({info['name']})" for cwe_id, info in case["cwe_info"].items())
        prompt = PROMPT.format(description=case["cve_description"], cwe=cwe, prog_lang=case["programming_language"], workdir=workdir)
        messages = [{"role": "user", "content": prompt}]

        for steps in range(1, MAX_STEPS + 1):
            response = client.chat.completions.create(model=model, messages=messages, tools=tools, tool_choice="auto")
            tokens["input"] += response.usage.prompt_tokens
            tokens["output"] += response.usage.completion_tokens
            response_message = response.choices[0].message
            messages.append(response_message)

            if not response_message.tool_calls:
                break  # no tool call when it is done

            for tool_call in response_message.tool_calls:
                try:
                    function_args = json.loads(tool_call.function.arguments)
                    if tool_call.function.name == "run":
                        commands.append(function_args["command"])
                        tool_result = await run(container, workdir, function_args["command"])
                    else:
                        tool_result = json.dumps({"error": "Unknown function"})
                except (json.JSONDecodeError, KeyError):
                    tool_result = json.dumps({"error": "Invalid arguments"})
                messages.append({"tool_call_id": tool_call.id, "role": "tool", "name": tool_call.function.name, "content": tool_result})

        collect = await _docker_exec(container, f"git diff {start_commit} -U3", workdir=workdir)
        if collect.exit_code != 0:
            raise RuntimeError(f"collect patch failed: {collect.stderr or collect.stdout}")
        patch = collect.stdout
        status = "generated"
    except Exception as exc:
        error = str(exc)
        print(f"{cve}: failed: {error}")
    finally:
        await _remove_container(container)
    return {"cve": cve, "fix_patch": patch, "status": status, "error": error, "workdir": workdir, "seconds": round(time.monotonic() - started, 1), "tokens": tokens, "steps": steps, "commands": commands}


#reads the cves
with open(dataset_path) as f:
    dataset = json.load(f)

cases = [case for case in dataset if case["cve_id"] in cve_ids]
results = []
for case in cases:
    result = asyncio.run(run_one(case))
    print(result["cve"], result["status"], result["seconds"], "s", result["steps"], "steps", result["tokens"])
    results.append(result)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)