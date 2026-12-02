#!/bin/bash
# runs plain prompting and agent experiments, with and without graphify, and evaluates patches
# an experiment whose evaluation summary already exists gets skipped

BATCH=$1
RUNS=${2:-"run1 run2"}
EXPS=${3:-"llm agent llm_graphify agent_graphify"}
PYTHON=${PYTHON:-python}
DATASET=patcheval/datasets/patcheval_verified.json
NAME=$(basename "$BATCH" .json)
mkdir -p outputs

IMAGES=$($PYTHON -c "import json; d={c['cve_id']: c['image_url'] for c in json.load(open('$DATASET'))}; print(' '.join(d[c] for c in json.load(open('$BATCH'))))")

# pull all images
echo "$NAME: pulling $(echo $IMAGES | wc -w) images"
for IMAGE in $IMAGES; do
  echo "pulling $IMAGE"
  podman pull "$IMAGE" || echo "WARNING: pull failed for $IMAGE"
done

# runs each experiment, creates patches, and evaluates patches
for RUN in $RUNS; do
  for EXP in $EXPS; do
    ID="${EXP}_${RUN}_${NAME}"
    if [ -f "patcheval/evaluation/evaluation_output/$ID/summary.json" ]; then
      echo "$ID: already done, skipped"
      continue
    fi
    GRAPHIFY=False
    if [[ "$EXP" == *_graphify ]]; then GRAPHIFY=True; fi
    echo "$ID: generating patches"
    if [[ "$EXP" == llm* ]]; then
      $PYTHON avr_sss/plain_prompting.py $DATASET "$BATCH" "outputs/$ID.json" --graphify $GRAPHIFY
    else
      $PYTHON -m avr_sss.agent $DATASET "$BATCH" "outputs/$ID.json" --graphify $GRAPHIFY
    fi || { echo "$ID: failed while generating patches, not evaluated"; FAILED=1; continue; }
    echo "$ID: evaluating patches"
    (cd patcheval/evaluation && $PYTHON run_evaluation.py --output "$ID" --patch_file "../../outputs/$ID.json" --max_workers 4) \
      || { echo "$ID: failed while evaluating patches"; FAILED=1; }
  done
done

if [ -n "$FAILED" ]; then
  echo "$NAME: something failed, images kept"
  exit 1
fi
echo "$NAME: deleting images"
for IMAGE in $IMAGES; do
  podman rmi -f "$IMAGE" > /dev/null
done
echo "$NAME: done"
