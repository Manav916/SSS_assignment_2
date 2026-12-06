# Evaluating LLM (plain prompting), Agent (custom) with and without Graphify

This folder contains code for our vulnerability repair experiments on PatchEval-Verified with GPT-5 mini. We compare plain prompting and a custom agent, each with and without a Graphify code graph, on 120 CVEs.

## Files

- `make_batches.py` picks the 120 CVEs, stratified by language, single vs multi-function vulnerabilities and CWE type, and saves them in `batches/cves_120.json`.
- `split_batches.py` splits the 120 CVEs into 8 batches of 15 (`batches/batch01.json` to `batch08.json`).
- `plain_prompting.py` gives the model the CVE description, CWEs and vulnerable functions in one prompt, puts the fixed functions back into the files and builds one patch per CVE. With `--graphify True`, the callers and callees of each vulnerable function are added to the prompt.
- `agent.py` runs the custom agent, which finds and fixes the vulnerability itself using shell commands inside the CVE's container (no network access, at most 100 steps). With `--graphify True`, it also gets a tool to query the code graph.
- `build_graphs.py` builds and caches the Graphify graph of each CVE's repository and answers graph queries for both scripts.
- `run_batch.sh` runs a batch. It pulls the images, generates and evaluates the patches with PatchEval's `run_evaluation.py`, and deletes the images at the end.

## Setup

To run the evaluations, install the packages with `pip install -r requirements.txt openai python-dotenv graphifyy`, and create `avr_sss/.env` with base model details. We have used open ai gpt-5-mini deployed on Azure, so we set `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY` and `AZURE_OPENAI_DEPLOYMENT`. We ran the containers with Podman: `agent.py` calls `docker`, so add a `docker` command that runs `podman` if Docker is not installed, and start Podman's socket (`systemctl --user enable --now podman.socket`, then `export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock`) for the evaluation.

## Running

From the repository root, run a batch with:

```bash
bash avr_sss/run_batch.sh batches/batch01.json
```

This runs all four set-ups (`llm`, `agent`, `llm_graphify`, `agent_graphify`) twice. To run only some, give the runs and set-ups as extra arguments, for example `bash avr_sss/run_batch.sh batches/batch01.json run1 llm_graphify`. To choose set-ups, you always have to give the runs first. Patches are saved in `outputs/` and evaluation results in `patcheval/evaluation/evaluation_output/`. Set-ups that already have results are skipped.
