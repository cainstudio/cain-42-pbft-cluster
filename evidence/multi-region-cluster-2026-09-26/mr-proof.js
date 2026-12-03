"use strict";
// Browser port of the fault-schedule checks in verify_multi_region_bundle.py. Needs pbft-proof.js (parse, N, esc).
async function mrRun() {
  const out = document.getElementById("mrout"), sum = document.getElementById("mrsum");
  const rows = [], add = (n, ok, d) => rows.push([n, ok, d || ""]);
  try {
    const B = parse(await (await fetch("PBFT_QC_BUNDLE.json", { cache: "no-store" })).text());
    const mr = B.multi_region, place = mr.topology.placement, members = Object.keys(place).sort();
    const byRegion = {}; for (const n of members) (byRegion[place[n]] = byRegion[place[n]] || []).push(n);
    add("replicas placed in 3 distinct regions", Object.keys(byRegion).length === 3, Object.keys(byRegion).sort().join(", "));
    const signers = q => { const s = new Set(Object.keys(q.bundle.individual_signatures)); if (q.leader_proposal) s.add(q.leader_proposal.sender_id); return s };
    const qcs = {}; for (const nd of Object.values(B.nodes)) for (const e of nd.certificates) (qcs[N(e.sequence)] = qcs[N(e.sequence)] || []).push(e);
    const single = Object.keys(qcs).filter(s => qcs[s].some(e => new Set([...signers(e.commit_qc)].map(x => place[x])).size < 2));
    add("every decision carries signatures from at least 2 regions", !single.length, Object.keys(qcs).length + " decisions");
    const ph = {}; for (const p of mr.phases) ph[p.phase] = p;
    for (const p of mr.phases) {
      const allowed = p.responses.filter(r => r.decision === "ALLOW").length, want = p.expected === "COMMIT" ? N(p.requests) : 0;
      add("phase " + p.phase + ": " + allowed + "/" + N(p.requests) + " committed, expected " + p.expected, allowed === want && p.result === "PASS");
    }
    const absent = (phase, down, label) => {
      const seqs = ph[phase].responses.filter(r => r.decision === "ALLOW").map(r => N(r.sequence));
      const hit = seqs.filter(s => (qcs[s] || []).some(e => down.some(d => signers(e.commit_qc).has(d))));
      add(phase + ": " + seqs.length + " decisions with no signature from stopped " + label + " [" + down.join(", ") + "]", seqs.length > 0 && !hit.length, "sequences " + seqs.join(","));
    };
    absent("B_mia_down", byRegion.mia, "mia region");
    absent("C_one_lax_replica_down", [byRegion.lax.slice().sort().pop()], "lax replica");
    absent("E_atl_region_and_primary_down", byRegion.atl, "atl region");
    const dres = ph.D_lax_host_down.responses.map(r => "mr/" + r.request_id);
    const leaked = Object.values(B.nodes).some(nd => nd.certificates.some(e => dres.some(r => JSON.stringify(e.prepare_qc.leader_proposal || {}).includes(r))));
    add("fail-closed phase: none of its requests is in any decision chain (never executed later)", !leaked);
    const failed = rows.filter(r => !r[1]).length;
    sum.innerHTML = (failed ? "<span class='bad'>FAILED</span> " : "<span class='ok'>FAULT SCHEDULE CONFIRMED BY SIGNATURES</span> ") + (rows.length - failed) + "/" + rows.length;
  } catch (e) { sum.innerHTML = "<span class='bad'>error: " + esc(e.message) + "</span>"; }
  out.innerHTML = "<table>" + rows.map(r => "<tr><td class='" + (r[1] ? "ok" : "bad") + "'>" + (r[1] ? "PASS" : "FAIL") + "</td><td>" + esc(r[0]) + (r[2] ? " <span class='mut'>(" + esc(r[2]) + ")</span>" : "") + "</td></tr>").join("") + "</table>";
}
document.getElementById("mrgo").onclick = mrRun;
