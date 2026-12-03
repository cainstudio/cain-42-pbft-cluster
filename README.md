# The CAIN-42 Byzantine trust fabric — PBFT cluster evidence

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

CAIN-42 is a **Byzantine trust fabric**: no agent, node or wrapper may vouch for itself. Decisions and evidence are co-signed by a PBFT validator quorum (**N = 3f+1 = 4, f = 1, Q = 2f+1 = 3**). Consensus *notarizes*. It never authorizes an action that policy denied.

| Evidence | Measured (re-run for this release where noted) |
|---|---|
| `evidence/four-server-cluster-2026-09-27` | Verifier re-run today: **29/29 checks, 264 quorum certificates verified**, including negative controls (altered digest, cross-cluster replay, cross-view replay, vote altered after signing: all rejected) |
| `evidence/pbft-byzantine-evidence-2026-11-16` | A primary signing **two conflicting PRE_PREPAREs** for the same slot, caught and contained by the honest replicas. Verifier re-run: **OK**. Disposable 4-container cluster on one host. |
| `evidence/soak-72h-2026-11-29` | **72.003-hour** soak of a 4-replica cluster, 72 signed hash-chained checkpoints, **386 injected faults/restarts, 3,224 view changes, 0 divergences, 0 anomalies**, 25,243 requests (23,086 allow / 2,157 deny). The record also counts 383 errors and 1,605 check errors; no verifier ships in this folder, and the record does not state the host topology. |
| `evidence/soak-multiregion-48h-2026-11-22`, `…-11-26` | Multi-region soaks on **cain-mr-03** that **did not complete 48 h** (the 11-22 soak failed at checkpoint 21; the 11-26 soak stopped at checkpoint 18) — published as they are |
| `evidence/cluster-evolution-2026-11-15`, `cluster-mr03-node1-restore-2026-11-16` | The 2026-11-15 PBFT safety incident (conflicting quorum certificates on cain-mr-02), the outage record and the restore. Found by our own soaks and disclosed. |
| `evidence/multi-region-cluster-…`, `byzantine-cluster-…`, `cluster-fault-test-…`, `bft-multiprocess-…`, `quorum-qaas-keystone-…` | Earlier cluster builds, fault tests and Quorum-QaaS receipts |
| `evidence/hourly-proof-latest` | The 30 most recent hourly proofs of the live cluster |


## Verify, don't trust

Each folder under `evidence/` ships its own standalone verifier (`verify_*.py`, or `verify_*.py.txt` to rename). These need only the standard library plus `pip install cryptography` and import no CAIN code. Pin keys from the issuer, not from the bundle.

## Not claimed

These are evidence and verifiers, not the implementation, which is FIRME AI CORPORATION IP. The work was done by the same team that wrote the code. There has been **no third-party audit and no external reviewer yet**. Validators are vendor-operated in one administrative domain. Read each folder's README and limitations before quoting.
