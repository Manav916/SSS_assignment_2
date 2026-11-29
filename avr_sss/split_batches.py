import json
import random

N_BATCHES = 8
SEED = 42

with open("batches/cves_120.json") as f:
    cves = json.load(f)

random.seed(SEED)
random.shuffle(cves)

size = len(cves) // N_BATCHES
for i in range(N_BATCHES):
    batch = cves[i * size:(i + 1) * size]
    with open(f"batches/batch{i + 1:02d}.json", "w") as f:
        json.dump(batch, f, indent=1)
    print(f"batch{i + 1:02d}.json: {len(batch)} CVEs")
