import { api, qs, downloadUrl, session } from "./api.js";
import { h, toast, kpi, fmtBytes, fmtNum, ts, pct, badge, statusBadge, hashCell, dataTable, searchBox, select, modal, kv, donut, barChart, groupedBars, empty, color, esc } from "./ui.js";
import { ctx, needRun, refreshCtx } from "./main.js";

const head = (t, s, ...a) => h("div", { class: "page-header" }, h("div", {}, h("h1", { class: "page-title" }, t), h("p", { class: "page-sub" }, s)), h("div", { class: "row page-actions" }, a));
const tabs = (items, el) => { const body = h("div"), bar = h("div", { class: "tabs" }); const show = (i) => { [...bar.children].forEach((c, j) => c.classList.toggle("on", i === j)); body.innerHTML = ""; body.append(items[i][1]()); }; items.forEach((it, i) => bar.append(h("a", { onclick: () => show(i) }, it[0]))); el.append(bar, body); show(0); };

export async function integrityAndCustody(el) {
  el.append(head("Evidence Integrity & Chain of Custody", "Cryptographic SHA-256 evidence integrity verification, working copy comparison, acquisition provenance, and tamper-evident hash-chained audit ledger."));
  tabs([
    ["Evidence Integrity & Acquisition", () => {
      const container = h("div");
      provenance(container);
      return container;
    }],
    ["Chain of Custody & Audit Ledger", () => {
      const container = h("div");
      hashchain(container);
      return container;
    }]
  ], el);
}

export async function provenance(el) {
  el.append(head("Evidence Integrity & Provenance", "Acquisition record, hashes, analysis history, model versions and the audit entries tied to each evidence item."));
  if (!ctx.caseId) { el.append(h("div", { class: "card" }, empty("No case selected"))); return; }
  const evs = (await api(`/cases/${ctx.caseId}/evidence`)).items;
  if (!evs.length) { el.append(h("div", { class: "card" }, empty("No evidence in this case"))); return; }
  const box = h("div"); let cur = evs.find((e) => e.kind === "disk_image") || evs[0];
  const load = async () => {
    box.innerHTML = ""; const p = await api(`/evidence/${cur.id}/provenance`), e = p.evidence;
    box.append(h("div", { class: "grid g2" }, h("div", { class: "card" }, h("h2", {}, "Acquisition record"), kv({ "Original file": e.original_name, Type: e.kind, Size: fmtBytes(e.size) + ` (${e.size} B)`, "SHA-256 (original)": h("span", { class: "mono" }, e.sha256), "SHA-256 (working copy)": h("span", { class: "mono" }, e.working_sha256), "Hashes match": e.sha256 === e.working_sha256 ? badge("yes", "ok") : badge("NO", "bad"), "Acquired by": e.acquired_by, "Acquired at (UTC)": ts(e.acquired_at), "Source description": e.source_description, "Reference time": e.reference_time, "Source timezone": e.source_timezone, "File mode of original": p.read_only_mode ? h("span", { class: "mono" }, p.read_only_mode + " (read-only)") : "n/a on this OS", "Last verification": `${ts(e.last_verified_at)} — ${e.last_verified_ok ? "OK" : "FAILED"}` }),
      h("div", { style: "margin-top:12px" }, h("button", { class: "btn p", onclick: async () => { const r = await api(`/evidence/${cur.id}/verify`, { method: "POST" }); toast(r.ok ? "Original and working copy both match the recorded SHA-256" : "INTEGRITY FAILURE", r.ok ? "ok" : "err"); load(); } }, "Re-verify now"))),
      h("div", { class: "card" }, h("h2", {}, "Analysis runs & model provenance"), p.runs.length ? p.runs.map((r) => h("div", { style: "border-bottom:1px solid var(--line);padding:8px 0" }, h("div", {}, h("b", {}, "Run #" + r.id), " ", statusBadge(r.status)), h("div", { class: "mut" }, `${ts(r.started_at)} → ${ts(r.finished_at)}`), h("div", { class: "mono mut" }, "model: " + (r.model_version || "none")), h("div", { class: "mut", style: "font-size:12px" }, `findings: ${r.findings.carved} recovered (${r.findings.carved_with_offset_and_hash} with offset+hash, ${r.findings.hash_verified} re-verified) · ${r.findings.fragments} fragments · ${r.findings.indicators} indicators`), h("div", { class: "mono mut", style: "font-size:11px" }, r.tool_versions || ""))) : empty("Never analysed"))));
    box.append(h("h2", { style: "margin:18px 0 8px" }, "Audit entries referencing this evidence"), h("div", { class: "card tight" }, h("div", { class: "tw" }, h("table", {}, h("thead", {}, h("tr", {}, ["#", "Time (UTC)", "Actor", "Action", "Entry hash"].map((x) => h("th", {}, x)))), h("tbody", {}, p.audit.map((a) => h("tr", {}, h("td", {}, a.id), h("td", { class: "mono nowrap" }, ts(a.ts)), h("td", {}, a.actor), h("td", {}, badge(a.action, "info")), h("td", {}, hashCell(a.hash)))))))));
  };
  el.append(h("div", { class: "tools" }, h("span", { class: "mut" }, "Evidence item"), select(evs.map((e) => [e.id, `#${e.id} ${e.original_name} (${e.kind})`]), String(cur.id), (v) => { cur = evs.find((e) => e.id == v); load(); })), box);
  load();
}

export async function hashchain(el) {
  el.append(head("Hash-Chain Verification", "Every action is appended to a SHA-256 hash-chained audit log. Sealed blocks add a Merkle root and light proof-of-work. This is blockchain-inspired local tamper evidence — a single-node ledger, not a distributed blockchain.",
    h("button", { class: "btn", onclick: async () => { try { const r = await api("/audit/seal", { method: "POST" }); toast(r.block ? `Block #${r.block.id} sealed (${r.block.entries} entries)` : "No new entries to seal", "ok"); location.reload(); } catch (e) { toast(e.message, "err"); } } }, "Seal new block")));
  const v = await api("/audit/verify"), blocks = (await api("/audit/blocks")).items;
  el.append(h("div", { class: "grid g4" }, kpi("Chain status", v.valid ? "VALID" : "BROKEN", v.valid ? "all hashes recompute correctly" : `first invalid entry #${v.first_invalid_id}: ${v.reason}`, v.valid ? "var(--ok)" : "var(--bad)"), kpi("Entries", fmtNum(v.entries), "hash-linked"), kpi("Sealed blocks", fmtNum(blocks.length), v.blocks ? (v.blocks.valid ? "Merkle roots verified" : "block verification FAILED") : ""), kpi("Chain head", v.head ? v.head.slice(0, 12) + "…" : "–", "record this value externally to anchor")));
  el.append(h("div", { style: "margin-top:12px" }, h("button", { class: "btn p", onclick: () => location.reload() }, "Re-verify entire chain")));
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Sealed blocks"), h("div", { class: "card tight" }, h("div", { class: "tw" }, h("table", {}, h("thead", {}, h("tr", {}, ["Block", "Sealed (UTC)", "Entries", "Merkle root", "Nonce", "Block hash"].map((x) => h("th", {}, x)))), h("tbody", {}, blocks.length ? blocks.map((b) => h("tr", {}, h("td", {}, b.id), h("td", { class: "mono" }, ts(b.ts)), h("td", {}, `#${b.first_entry}–#${b.last_entry}`), h("td", {}, hashCell(b.merkle_root)), h("td", {}, b.nonce), h("td", {}, hashCell(b.hash)))) : h("tr", {}, h("td", { colspan: 6 }, empty("No blocks sealed yet"))))))));
  let q = "";
  const t = dataTable({ pageSize: 30, columns: [{ label: "#", key: "id" }, { label: "Time (UTC)", render: (a) => h("span", { class: "mono nowrap" }, ts(a.ts)) }, { label: "Actor", key: "actor" }, { label: "Action", render: (a) => badge(a.action, "info") }, { label: "Entity", render: (a) => `${a.entity || ""} ${a.entity_id || ""}` }, { label: "Details", render: (a) => h("span", { class: "mono mut" }, a.details.slice(0, 120)) }, { label: "prev_hash", render: (a) => hashCell(a.prev_hash) }, { label: "hash", render: (a) => hashCell(a.hash) }], load: (p) => api("/audit" + qs({ ...p, q })) });
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Audit log"), h("div", { class: "tools" }, searchBox((x) => { q = x; t.refresh(); })), t.el);
}

export async function reports(el) {
  el.append(head("Forensic Investigation Report Generation", "Official case reports generated from verified analysis results across all 11 forensic sections. Reports are cryptographically signed with SHA-256 and appended to the audit ledger."));
  if (!needRun(el, "reports")) return;
  
  const c = ctx.cases.find((x) => x.id === ctx.caseId);
  const gen = (fmt, label, desc, isPrimary) => {
    const btn = h("button", {
      class: "btn" + (isPrimary ? " p" : ""),
      onclick: async (e) => {
        btn.disabled = true;
        btn.textContent = `Generating ${fmt.toUpperCase()}…`;
        try {
          const r = await api(`/runs/${ctx.runId}/report`, { method: "POST", body: { fmt } });
          toast(`${fmt.toUpperCase()} report generated (ID: #${r.id}, SHA: ${r.sha256.slice(0, 12)}…)`, "ok");
          t.reload();
        } catch (x) {
          toast(x.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = label;
        }
      }
    }, label);
    return h("div", { class: "card", style: "flex:1;min-width:240px;display:flex;flex-direction:column;justify-content:space-between" },
      h("div", {},
        h("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:8px" },
          h("h3", { style: "margin:0" }, fmt.toUpperCase() + " Format"),
          badge(isPrimary ? "Academic / Legal" : fmt === "html" ? "Interactive" : "API / SIEM", isPrimary ? "ok" : "info")
        ),
        h("p", { class: "mut", style: "font-size:12.5px;margin:0 0 12px" }, desc)
      ),
      btn
    );
  };
  
  el.append(h("div", { class: "notice", style: "margin-bottom:16px" },
    h("b", {}, `Active Target: `), `${c ? c.case_number : "Case #" + ctx.caseId} · Analysis Run #${ctx.runId}. Reports will include all 11 forensic sections computed for this investigation.`
  ));
  
  el.append(h("div", { class: "row", style: "margin-bottom:20px" },
    gen("pdf", "Generate PDF Report", "Formal academic & investigation documentation with running headers, footers, table layouts, and verification hashes.", true),
    gen("html", "Generate HTML Report", "Interactive standalone web report with BITLOOM enterprise styling, printable directly from any browser.", false),
    gen("json", "Generate JSON Report", "Structured machine-readable investigation findings adhering to standard forensic analysis schemas.", false)
  ));
  
  const t = dataTable({
    columns: [
      { label: "Report ID", key: "id", render: (r) => h("b", {}, `#${r.id}`) },
      { label: "Run Reference", render: (r) => `Run #${r.run_id}` },
      { label: "Format", render: (r) => badge(r.fmt.toUpperCase(), r.fmt === "pdf" ? "ok" : "info") },
      { label: "Generated (UTC)", render: (r) => ts(r.created_at) },
      { label: "SHA-256 Digest", render: (r) => hashCell(r.sha256) },
      { label: "Actions", render: (r) => h("div", { class: "row", style: "flex-wrap:nowrap" },
        r.fmt === "html" ? h("a", { class: "btn sm", target: "_blank", href: downloadUrl(`/reports/${r.id}/download?inline=1`) }, "Open in New Tab") : null,
        h("a", { class: "btn sm p", href: downloadUrl(`/reports/${r.id}/download`) }, "Download")
      ) }
    ],
    load: async () => { const r = await api(`/cases/${ctx.caseId}/reports`); return { items: r.items, total: r.items.length }; },
    emptyText: "No reports generated for this case yet. Click a button above to generate your first report."
  });
  
  el.append(h("h2", { style: "margin:20px 0 10px" }, "Generated Investigation Reports"), t.el);

  el.append(h("h2", { style: "margin:28px 0 10px" }, "Forensic Evidence Data Exports (CSV)"),
    h("div", { class: "grid g3", style: "margin-bottom:20px" },
      h("div", { class: "card", style: "display:flex;flex-direction:column;justify-content:space-between" },
        h("div", {},
          h("h3", {}, "Carved Files Manifest"),
          h("p", { class: "mut", style: "font-size:12.5px;margin:0 0 12px" }, "Complete spreadsheet of all signature-carved and MFT-recovered files with SHA-256 hashes, byte offsets, and ML classifications.")
        ),
        h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/carved/export.csv`) }, "Export Carved Files CSV")
      ),
      h("div", { class: "card", style: "display:flex;flex-direction:column;justify-content:space-between" },
        h("div", {},
          h("h3", {}, "Investigation Timeline"),
          h("p", { class: "mut", style: "font-size:12.5px;margin:0 0 12px" }, "Normalized chronology of filesystem, event log, network, and ransomware events with anomaly detection flags.")
        ),
        h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/timeline/export.csv`) }, "Export Timeline CSV")
      ),
      h("div", { class: "card", style: "display:flex;flex-direction:column;justify-content:space-between" },
        h("div", {},
          h("h3", {}, "Anti-Forensic Indicators"),
          h("p", { class: "mut", style: "font-size:12.5px;margin:0 0 12px" }, "Detailed table of all detected anti-forensic techniques (timestomping, log wiping, shadow copy deletion) with review statuses.")
        ),
        h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/indicators/export.csv`) }, "Export Indicators CSV")
      )
    )
  );
}

function cmTable(m) {
  const L = m.labels, mx = Math.max(...m.confusion_matrix.flat(), 1);
  return h("div", { class: "tw", style: "max-height:none" }, h("table", { class: "cm" }, h("thead", {}, h("tr", {}, h("th", {}, "true ↓ / pred →"), L.map((l) => h("th", {}, l)))), h("tbody", {}, m.confusion_matrix.map((row, i) => h("tr", {}, h("th", {}, L[i]), row.map((v, j) => h("td", { style: `background:rgba(${i === j ? "33,102,204" : "220,38,38"},${v ? 0.12 + 0.55 * v / mx : 0});${v ? "" : "color:#5F738E"}` }, v)))))));
}
export async function evaluation(el) {
  el.append(head("Model & Integration Evaluation", "Measured results only: the classifier's held-out metrics and the A/B/C ablation run on controlled synthetic scenarios. Nothing here is pre-filled."));
  const models = (await api("/ml/models")).items, act = models.find((m) => m.active);
  if (act) {
    const m = await api(`/ml/models/${act.version}/metrics`), t = m.selected_test;
    el.append(h("div", { class: "card" }, h("h2", {}, "Fragment classifier — held-out test (split by source file)"), h("div", { class: "grid g4" }, kpi("Accuracy", pct(t.accuracy)), kpi("Macro precision", pct(t.macro_precision)), kpi("Macro recall", pct(t.macro_recall)), kpi("Macro F1", pct(t.macro_f1)), kpi("Mean false-positive rate", pct(t.macro_fpr, 2))),
      h("div", { class: "grid g2", style: "margin-top:14px" }, h("div", {}, h("h3", {}, "Confusion matrix (" + m.algorithm + ")"), cmTable(t)),
        h("div", {}, h("h3", {}, "Model comparison (macro F1, test)"), barChart(Object.entries(m.all_models_test).map(([k, v]) => ({ label: k.replace("_", " "), value: v.macro_f1 })), { hgt: 170, fmt: (v) => v.toFixed(2) }),
          h("h3", { style: "margin-top:8px" }, "Per-class (selected)"), h("table", {}, h("thead", {}, h("tr", {}, ["Class", "P", "R", "F1", "FPR", "n"].map((x) => h("th", {}, x)))), h("tbody", {}, Object.entries(t.per_class).map(([k, v]) => h("tr", {}, h("td", {}, k), h("td", {}, v.precision.toFixed(2)), h("td", {}, v.recall.toFixed(2)), h("td", {}, v.f1.toFixed(2)), h("td", {}, v.fpr.toFixed(3)), h("td", {}, v.support))))))),
      h("p", { class: "mut", style: "margin:10px 0 0;font-size:12px" }, `Unknown threshold ${m.unknown_threshold}: coverage ${pct(t.with_unknown_threshold.coverage)}, accuracy on accepted blocks ${pct(t.with_unknown_threshold.accuracy_on_accepted)}. ` + (m.ood_unknown_test ? `Out-of-class file types (${m.ood_unknown_test.types.join(", ")}): ${pct(m.ood_unknown_test.rejected_as_unknown)} of ${m.ood_unknown_test.n_blocks} blocks rejected as unknown. ` : "") + `Dataset: ${fmtNum(m.dataset.n_blocks)} blocks (${m.dataset.n_test} test). ${m.caveat}`)));
  } else el.append(h("div", { class: "note" }, "No trained model — run `python -m ml.train`."));

  const wrap = h("div"), nS = h("input", { type: "number", value: 5, min: 1, max: 30, style: "width:80px" }), nD = h("input", { type: "number", value: 36, min: 12, max: 120, style: "width:80px" });
  el.append(h("h2", { style: "margin:22px 0 8px" }, "A / B / C integration experiment"), h("div", { class: "card" }, h("div", { class: "row", style: "align-items:flex-end" }, h("label", { class: "f", style: "margin:0" }, h("span", {}, "Scenarios"), nS), h("label", { class: "f", style: "margin:0" }, h("span", {}, "Documents per scenario"), nD),
    h("button", { class: "btn p", onclick: async () => { try { const r = await api("/evaluation/run", { method: "POST", body: { n_scenarios: +nS.value, n_docs: +nD.value } }); toast("Experiment started — it runs the real pipeline on each scenario", "ok"); show(r.id); } catch (e) { toast(e.message, "err"); } } }, "Run experiment")),
    h("p", { class: "mut", style: "margin:8px 0 0;font-size:12px" }, "A = signature carving + ML classification · B = A + anti-forensic indicators (disk image only) · C = full integrated pipeline. Each scenario is generated from a fresh seed with randomised wiping/logging variants.")), wrap);
  const list = (await api("/evaluation")).items;
  let timer;
  async function show(id) {
    clearInterval(timer); wrap.innerHTML = "";
    const x = await api("/evaluation/" + id);
    wrap.append(h("div", { class: "tools", style: "margin-top:12px" }, h("span", { class: "mut" }, "Experiment"), select(list.map((e) => [e.id, `#${e.id} · ${ts(e.created_at)} · ${e.status}`]).concat(list.find((e) => e.id === id) ? [] : [[id, `#${id}`]]), String(id), (v) => show(+v))));
    if (x.status === "running") { wrap.append(h("div", { class: "card" }, "Running… (this page refreshes automatically)")); timer = setInterval(async () => { if (!document.body.contains(wrap)) return clearInterval(timer); const y = await api("/evaluation/" + id); if (y.status !== "running") { clearInterval(timer); show(id); } }, 3000); return; }
    if (x.status === "failed") { wrap.append(h("div", { class: "card" }, h("b", { style: "color:var(--bad)" }, "Experiment failed"), h("pre", { class: "mono", style: "white-space:pre-wrap" }, x.error))); return; }
    const R = x.results, S = R.summary, g = (c, k) => (S[c][k] ? S[c][k].mean : null), cfgs = [["A", "A baseline", "#64748B"], ["B", "B + anti-forensics", "#397EDB"], ["C", "C integrated", "#2166CC"]];
    const ser = (keys) => cfgs.map(([c, n, col]) => ({ name: n, color: col, values: keys.map((k) => g(c, k)) }));
    const mrow = (label, k, f = (v) => pct(v)) => h("tr", {}, h("td", {}, label), cfgs.map(([c]) => { const a = S[c][k]; return h("td", {}, a ? h("span", {}, f(a.mean), a.ci95 != null ? h("span", { class: "mut" }, " ±" + f(a.ci95)) : "") : h("span", { class: "mut" }, "N/A")); }));
    wrap.append(h("div", { class: "row", style: "margin-bottom:10px" }, ["csv", "json", "html"].map((f) => h("a", { class: "btn sm", href: downloadUrl(`/evaluation/${id}/download?fmt=${f}`) }, "Download " + f.toUpperCase())), h("span", { class: "mut" }, `${R.n_scenarios} scenarios · model ${R.model_version} · mean ± 95% CI`)));
    wrap.append(h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, "Anti-forensic detection"), groupedBars(["Precision", "Recall", "False-positive rate"], ser(["af.precision", "af.recall", "af.fpr"]))),
      h("div", { class: "card" }, h("h2", {}, "Recovery, timeline & provenance"), groupedBars(["Recovery rate", "Recovery (excl. wiped)", "Timeline accuracy", "Provenance completeness"], ser(["recovery_rate", "recovery_rate_excluding_wiped", "timeline.accuracy", "provenance_completeness"]))),
      h("div", { class: "card" }, h("h2", {}, "Processing time (s)"), barChart(cfgs.map(([c, n, col]) => ({ label: n, value: g(c, "seconds") || 0, color: col })), { hgt: 190, fmt: (v) => v.toFixed(2) })),
      h("div", { class: "card" }, h("h2", {}, "Peak memory (MB, Python heap)"), barChart(cfgs.map(([c, n, col]) => ({ label: n, value: g(c, "peak_mem_mb") || 0, color: col })), { hgt: 190, fmt: (v) => v.toFixed(0) }))));
    wrap.append(h("div", { class: "card tight", style: "margin-top:14px" }, h("div", { class: "tw", style: "max-height:none" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Metric"), cfgs.map(([, n]) => h("th", {}, n)))), h("tbody", {},
      mrow("Fragment accuracy", "classification.accuracy"), mrow("Fragment macro-F1", "classification.macro_f1"), mrow("Fragment macro precision", "classification.macro_precision"), mrow("Fragment macro recall", "classification.macro_recall"), mrow("Fragment mean FPR", "classification.macro_fpr", (v) => pct(v, 2)), mrow("Fragment unknown rate", "classification.unknown_rate"),
      mrow("File recovery rate", "recovery_rate"), mrow("Recovery rate (excl. content-wiped)", "recovery_rate_excluding_wiped"), mrow("Anti-forensic precision", "af.precision"), mrow("Anti-forensic recall", "af.recall"), mrow("Anti-forensic false-positive rate", "af.fpr", (v) => pct(v, 2)),
      mrow("Timeline accuracy (all events)", "timeline.accuracy"), mrow("Timeline accuracy (file events)", "timeline.mft_event_accuracy"), mrow("Timeline accuracy (log events)", "timeline.eventlog_event_accuracy"), mrow("Unflagged wrong $SI events", "timeline.unflagged_wrong_events", (v) => v.toFixed(1)),
      mrow("Ransomware encrypted-file precision", "ransomware.encrypted_files.precision"), mrow("Ransomware encrypted-file recall", "ransomware.encrypted_files.recall"), mrow("Ransom-note precision", "ransomware.ransom_notes.precision"), mrow("Ransom-note recall", "ransomware.ransom_notes.recall"),
      mrow("Provenance completeness", "provenance_completeness"), mrow("Processing time (s)", "seconds", (v) => v.toFixed(2)), mrow("Peak memory (MB)", "peak_mem_mb", (v) => v.toFixed(0)))))));
    wrap.append(h("div", { class: "card", style: "margin-top:14px" }, h("h2", {}, "How to read these results (limitations)"), h("ul", { class: "mut", style: "line-height:1.7;margin:0;padding-left:18px" }, R.limitations.map((l) => h("li", {}, l)), h("li", {}, R.classifier_note))));
  }
  if (list.length) show(list[0].id);
}

export async function mobile(el) {
  el.append(head("Mobile Forensics Extension (ALEAPP / iLEAPP)", "Extension module, separate from the Windows/NTFS core. Imports a report ZIP, hashes every file into a manifest, and lets you re-verify the report later."));
  el.append(h("div", { class: "note" }, "Validation status: tested only with synthetic fixtures that follow the documented ALEAPP/iLEAPP layout (_TSV Exports/*.tsv, _Timeline/tl.db). It has not yet been exercised against real tool output; column names vary per module, so timestamps are detected heuristically."));
  if (!ctx.caseId) { el.append(h("div", { class: "card" }, empty("No case selected"))); return; }
  const file = h("input", { type: "file", accept: ".zip" }), tz = h("input", { value: "UTC", style: "width:140px" });
  el.append(h("div", { class: "card" }, h("div", { class: "row", style: "align-items:flex-end" }, h("label", { class: "f", style: "margin:0" }, h("span", {}, "Report folder as ZIP"), file), h("label", { class: "f", style: "margin:0" }, h("span", {}, "Device timezone"), tz),
    h("button", { class: "btn p", onclick: async () => { if (!file.files[0]) return toast("Choose a ZIP", "err"); const f = new FormData(); f.append("file", file.files[0]); f.append("source_timezone", tz.value); try { const r = await api(`/cases/${ctx.caseId}/mobile/import`, { method: "POST", form: f }); toast(`Imported ${r.rows} rows from ${r.files} files`, "ok"); r.warnings.forEach((w) => toast(w)); render(); } catch (e) { toast(e.message, "err"); } } }, "Import report"))));
  const box = h("div"); el.append(box);
  async function render() {
    box.innerHTML = ""; const imps = (await api(`/cases/${ctx.caseId}/mobile`)).items;
    if (!imps.length) { box.append(h("div", { class: "card", style: "margin-top:14px" }, empty("No mobile reports imported"))); return; }
    box.append(h("h2", { style: "margin:18px 0 8px" }, "Imported reports"), h("div", { class: "card tight" }, h("div", { class: "tw", style: "max-height:none" }, h("table", {}, h("thead", {}, h("tr", {}, ["Report", "Tool", "Files", "Rows", "Manifest SHA-256", "Imported", ""].map((x) => h("th", {}, x)))),
      h("tbody", {}, imps.map((i) => h("tr", {}, h("td", {}, i.report_name), h("td", {}, badge(i.tool, "info")), h("td", {}, i.n_files), h("td", {}, i.n_rows), h("td", {}, hashCell(i.manifest_sha256)), h("td", { class: "mono" }, ts(i.imported_at)),
        h("td", {}, h("div", { class: "row", style: "flex-wrap:nowrap" }, h("button", { class: "btn sm", onclick: () => view(i) }, "Browse"), h("button", { class: "btn sm", onclick: async () => { const r = await api(`/mobile/${i.id}/verify`, { method: "POST" }); toast(r.ok ? "Report archive and every file hash match the manifest" : "REPORT MODIFIED: " + JSON.stringify(r.manifest), r.ok ? "ok" : "err"); } }, "Verify integrity"))))))))));
  }
  const view = (imp) => {
    let q = "", mod = ""; const t = dataTable({ pageSize: 50, columns: [{ label: "Time (UTC)", render: (a) => h("span", { class: "mono" }, ts(a.time_utc)) }, { label: "Module", render: (a) => badge(a.module, "info") }, { label: "Summary", key: "summary" }], load: (p) => api(`/mobile/${imp.id}/artifacts` + qs({ ...p, q, module: mod })) });
    box.append(h("h2", { style: "margin:18px 0 8px" }, "Artefacts — " + imp.report_name), h("div", { class: "tools" }, searchBox((v) => { q = v; t.refresh(); }), h("input", { placeholder: "module name", onchange: (e) => { mod = e.target.value; t.refresh(); } })), t.el);
  };
  render();
}

export async function settings(el) {
  el.append(head("Settings & User Management", "Administrators manage accounts, ML models and global defaults."));
  const me = session.user, S = await api("/settings");
  el.append(h("div", { class: "grid g2" }, h("div", { class: "card" }, h("h2", {}, "Server configuration"), kv({ "Default timezone": S.settings.default_timezone, "Max upload": S.max_upload_mb + " MB", "Block difficulty": S.block_difficulty + " hex zeros", "Open registration": String(S.open_registration), "Signed in as": `${me.username} (${me.role})` })),
    h("div", { class: "card" }, h("h2", {}, "Roles"), h("ul", { class: "mut", style: "margin:0;padding-left:18px;line-height:1.7" }, h("li", {}, h("b", {}, "admin"), " – users, models, settings, evaluation"), h("li", {}, h("b", {}, "analyst"), " – cases, evidence, analysis, reviews, reports"), h("li", {}, h("b", {}, "viewer"), " – read-only access")))));
  if (me.role !== "admin") { el.append(h("div", { class: "note", style: "margin-top:14px" }, "User and model management require the administrator role.")); return; }
  const u = (await api("/users")).items;
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Users"), h("div", { class: "card tight" }, h("table", {}, h("thead", {}, h("tr", {}, ["User", "Email", "Role", "Active", "Created"].map((x) => h("th", {}, x)))), h("tbody", {}, u.map((x) => h("tr", {}, h("td", {}, x.username), h("td", { class: "mut" }, x.email || ""),
    h("td", {}, select(["admin", "analyst", "viewer"], x.role, async (v) => { try { await api("/users/" + x.id, { method: "PATCH", body: { role: v } }); toast("Role updated", "ok"); } catch (e) { toast(e.message, "err"); } })),
    h("td", {}, h("input", { type: "checkbox", checked: !!x.active, onchange: async (e) => { try { await api("/users/" + x.id, { method: "PATCH", body: { active: e.target.checked } }); toast("Updated", "ok"); } catch (er) { toast(er.message, "err"); e.target.checked = !e.target.checked; } } })), h("td", { class: "mono" }, ts(x.created_at))))))));
  const models = (await api("/ml/models")).items, st = h("span", { class: "mut" });
  const train = h("button", { class: "btn p", onclick: async () => { try { await api("/ml/train", { method: "POST", body: { files_per_class: 100 } }); toast("Training started (about a minute)"); const iv = setInterval(async () => { const s = await api("/ml/train/status"); st.textContent = s.running ? "training…" : s.error ? "failed: " + s.error : s.log; if (!s.running) { clearInterval(iv); if (!s.error) location.reload(); } }, 3000); } catch (e) { toast(e.message, "err"); } } }, "Train new model from local files");
  el.append(h("h2", { style: "margin:18px 0 8px" }, "ML models"), h("div", { class: "tools" }, train, st), h("div", { class: "card tight" }, h("table", {}, h("thead", {}, h("tr", {}, ["Version", "Algorithm", "Block", "SHA-256", "Created", "Active", ""].map((x) => h("th", {}, x)))), h("tbody", {}, models.map((m) => h("tr", {}, h("td", { class: "mono" }, m.version), h("td", {}, m.algorithm), h("td", {}, m.block_size), h("td", {}, hashCell(m.model_sha256)), h("td", { class: "mono" }, ts(m.created_at)), h("td", {}, m.active ? badge("active", "ok") : ""),
    h("td", {}, m.active ? "" : h("button", { class: "btn sm", onclick: async () => { await api(`/ml/models/${m.version}/activate`, { method: "POST" }); location.reload(); } }, "Activate"))))))));
}

export const investigationReports = reports;

