import collections
import json
import os
import random

DATASET = "patcheval/datasets/patcheval_verified.json"
OUT_DIR = "batches"
SEED = 42

# Multi func CVEs per langauge
CVES_PER_GROUP = {
    ("Go", True): 12,
    ("JavaScript", True): 11,
    ("Python", True): 17,
    ("Go", False): 28,
    ("JavaScript", False): 29,
    ("Python", False): 23,
}

# vulnerability types by CWE
CWE_TYPES = {
    "CWE-22": "path traversal",
    "CWE-94": "code injection",
    "CWE-77": "command injection",
    "CWE-78": "command injection",
    "CWE-73": "file control",
    "CWE-601": "open redirect",
    "CWE-89": "sql injection",
    "CWE-285": "authorization",
    "CWE-862": "authorization",
    "CWE-863": "authorization",
}

# helper functions
def is_multi_function(case):
    return len(case["vul_func"]) > 1

def first_cwe(case):
    return list(case["cwe_info"])[0]

def cwe_type(case):
    return CWE_TYPES.get(first_cwe(case), "other")


def pick_from_group(cases, n):

    cases_by_type = collections.defaultdict(list)
    for case in cases:
        cases_by_type[cwe_type(case)].append(case)
    for type_cases in cases_by_type.values():
        random.shuffle(type_cases)

    type_order = sorted(cases_by_type, key=lambda t: (t == "other", -len(cases_by_type[t])))

    picked = []
    while len(picked) < n:
        for t in type_order:
            if cases_by_type[t] and len(picked) < n:
                picked.append(cases_by_type[t].pop())
    return picked


def main():
    random.seed(SEED)
    with open(DATASET) as f:
        dataset = json.load(f)
    dataset.sort(key=lambda case: case["cve_id"])

    # pick the CVEs group by group
    selected = []
    for (language, multi), n in CVES_PER_GROUP.items():
        group = [case for case in dataset if case["programming_language"] == language and is_multi_function(case) == multi]
        selected += pick_from_group(group, n)

    # save them
    selected.sort(key=lambda case: (case["programming_language"], is_multi_function(case), cwe_type(case), case["cve_id"]))
    os.makedirs(OUT_DIR, exist_ok=True)

    # store cve ids
    with open(f"{OUT_DIR}/cves_120.json", "w") as f:
        json.dump([case["cve_id"] for case in selected], f, indent=1)

    # store cve with info
    with open(f"{OUT_DIR}/selection.json", "w") as f:
        overview = [{"cve": case["cve_id"],
                     "language": case["programming_language"],
                     "multi_function": is_multi_function(case),
                     "cwe": first_cwe(case),
                     "cwe_type": cwe_type(case)} for case in selected]
        json.dump(overview, f, indent=1)

if __name__ == "__main__":
    main()
