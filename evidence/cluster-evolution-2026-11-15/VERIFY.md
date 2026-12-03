# Verify this evidence

## 1. Verify the 48-hour soak bundle

```bash
BASE=https://clawx.click/evidence/soak-multiregion-48h-2026-11-15-mr03b
curl -so verify_soak.py "$BASE/verify_soak.py.txt"
curl -so verify_pbft_qc_bundle.py "$BASE/verify_pbft_qc_bundle.py.txt"
curl -so checkpoint-0000.json "$BASE/checkpoint-0000.json"
python3 verify_soak.py "$BASE"
```

At the time of publication this returns `VALID checkpoint-0000.json` and `VERDICT: RUNNING (0.008 of 48.0 h)`. It will only return `PASS` after the final checkpoint at 48 hours.

## 2. Verify the equivocation proof

Open `EQUIVOCATION-PROOF.json`. Both messages are signed by `cain-mr2-node-4` at **view 3439, sequence 1874688**, with different `request_digest` values and different snapshot hashes. That is the definition of PRE_PREPARE equivocation. The cluster's durable evidence record was produced by node-2, detected by node-1.

The full evidence database is preserved privately at `/root/node2-divergent-2026-11-15.tar.gz`; its hash is in `SNAPSHOT-MANIFEST.json`.

## 3. Verify the new cluster

```bash
for i in 1 2 3 4; do
  curl -s "http://10.88.0.$i:2981$i/api/v1/cluster/pbft/status" | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["node_id"], d["health_state"], d["commit_index"], d["application_state_hash"])'
done
```

Expected: four `HEALTHY` nodes, one commit index, one application state hash, no `quarantined_nodes`.

## 4. Verify the guard

```bash
python3 -m pytest tests/test_pbft_leader_equivocation.py -q
```

Expected: 3 passed. The test uses the exact digests from the proof; the second, different digest is refused with `refusing to equivocate`.

## What is not claimed

- No third-party audit or certification.
- The old cluster is quarantined, not repaired.
- The 48-hour soak is running, not passed.
- The quorum is vendor-operated.
