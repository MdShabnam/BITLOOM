import { api, qs, downloadUrl } from "./api.js";
import { h, toast, kpi, fmtBytes, fmtNum, ts, pct, badge, sevBadge, statusBadge, hashCell, dataTable, searchBox, select, modal, kv, donut, barChart, stackedTimeline, gauge, color, empty, esc } from "./ui.js";
import { ctx, needRun } from "./main.js";

const head = (t, s, ...a) => h("div", { class: "page-header" }, h("div", {}, h("h1", { class: "page-title" }, t), h("p", { class: "page-sub" }, s)), h("div", { class: "row page-actions" }, a));
const tabs = (items, el) => { const body = h("div"), bar = h("div", { class: "tabs" }); const show = (i) => { [...bar.children].forEach((c, j) => c.classList.toggle("on", i === j)); body.innerHTML = ""; body.append(items[i][1]()); }; items.forEach((it, i) => bar.append(h("a", { onclick: () => show(i) }, it[0]))); el.append(bar, body); show(0); };

export async function carving(el) {
  el.append(head("ML-Assisted File Carving & Reconstruction", "Signature carving with structural validation, plus reconstruction of deleted files from MFT run lists (handles fragmented files). Every recovered file is SHA-256 hashed."));
  if (!needRun(el, "recovered files")) return;
  const run = await api("/runs/" + ctx.runId), s = run.summary;
  const cnt = { valid: 0, truncated: 0, damaged: 0, wiped: 0, unvalidated: 0 };
  el.append(h("div", { class: "grid g4" }, kpi("Carved by signature", fmtNum(s.carved), "contiguous files"), kpi("Recovered via MFT", fmtNum(s.recovered_from_mft), `${fmtNum(s.deleted_files)} deleted records`), kpi("MFT record slots", fmtNum(s.mft_records), `${fmtNum(s.valid_records)} valid`), kpi("Carving + recovery time", ((run.stage_seconds.carving || 0) + (run.stage_seconds.mft_recovery || 0)).toFixed(2) + " s", "wall clock")));
  const f = { method: "", status: "", kind: "", q: "" };
  tabs([["Recovered files", () => {
    const t = dataTable({
      pageSize: 50, columns: [
        { label: "Method", render: (r) => badge(r.method === "signature_carving" ? "carved" : "MFT-deleted", r.method === "signature_carving" ? "info" : "ok") }, { label: "Name / record", sort: null, render: (r) => r.original_name ? h("span", {}, r.original_name, h("span", { class: "mut" }, " · rec " + r.record_no)) : h("span", { class: "mut" }, "(carved)") },
        { label: "Type", key: "kind" }, { label: "Offset", sort: "offset", render: (r) => r.offset == null ? "" : h("span", { class: "mono" }, "0x" + r.offset.toString(16)) }, { label: "Length", sort: "length", render: (r) => fmtBytes(r.length) },
        { label: "Status", sort: "status", render: (r) => h("span", { title: r.note }, statusBadge(r.status)) }, { label: "Alloc.", render: (r) => r.method === "signature_carving" ? (r.in_allocated_space ? badge("allocated", "mut") : badge("unallocated", "warn")) : "" },
        { label: "ML class", sort: "ml_confidence", render: (r) => r.ml_label ? `${r.ml_label} (${r.ml_confidence.toFixed(2)})` : "" }, { label: "SHA-256", render: (r) => hashCell(r.sha256) },
        { label: "", render: (r) => h("div", { class: "row", style: "flex-wrap:nowrap" }, h("a", { class: "btn sm", href: downloadUrl(`/carved/${r.id}/download`) }, "Download"), h("button", { class: "btn sm", onclick: async () => { try { const v = await api(`/carved/${r.id}/verify`, { method: "POST" }); toast(v.ok ? "SHA-256 verified" : "HASH MISMATCH", v.ok ? "ok" : "err"); } catch (e) { toast(e.message, "err"); } } }, "Verify")) }],
      load: (p) => api(`/runs/${ctx.runId}/carved` + qs({ ...p, method: f.method, status: f.status, kind: f.kind, q: f.q })), emptyText: "Nothing recovered with these filters."
    });
    return h("div", {}, h("div", { class: "tools" }, searchBox((v) => { f.q = v; t.refresh(); }, "Name or SHA-256…"), select([["signature_carving", "Carved"], ["mft_deleted_recovery", "MFT-deleted"]], "", (v) => { f.method = v; t.refresh(); }, "All methods"),
      select(["valid", "truncated", "damaged", "wiped", "unvalidated"], "", (v) => { f.status = v; t.refresh(); }, "All statuses"), select(["jpeg", "png", "pdf", "zip", "gif", "pe", "sqlite", "unknown"], "", (v) => { f.kind = v; t.refresh(); }, "All types"),
      h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/carved/export.csv`) }, "Export CSV")),
      h("div", { class: "note" }, "'wiped' = deleted file whose clusters are uniform (content destroyed). 'damaged'/'truncated' = structure validation failed or footer missing. Contiguous carving cannot reassemble fragmented files; those are recovered through MFT run lists where the record survives."), t.el);
  }], ["MFT entries / deleted files", () => {
    let q = "", state = "deleted";
    const t = dataTable({
      pageSize: 50, columns: [{ label: "#", sort: "record_no", key: "record_no" }, { label: "Path", sort: "path", render: (r) => r.path || h("span", { class: "mut" }, r.slot_state === "zeroed" ? "(zeroed record slot)" : r.slot_state === "invalid" ? "(invalid slot)" : "") },
      { label: "State", render: (r) => r.slot_state !== "record" ? badge(r.slot_state, "warn") : r.in_use ? badge("in use", "ok") : badge("deleted", "bad") }, { label: "Size", sort: "size", render: (r) => fmtBytes(r.size) }, { label: "Signature", key: "signature" },
      { label: "$SI modified", sort: "si_m", render: (r) => h("span", { class: "mono" }, ts(r.si_m)) }, { label: "$FN modified", sort: "fn_m", render: (r) => h("span", { class: "mono" }, ts(r.fn_m)) }, { label: "Content SHA-256", render: (r) => hashCell(r.content_sha256) }],
      load: (p) => api(`/runs/${ctx.runId}/mft` + qs({ ...p, q, state }))
    });
    return h("div", {}, h("div", { class: "tools" }, searchBox((v) => { q = v; t.refresh(); }), select([["deleted", "Deleted files"], ["active", "Active files"], ["zeroed", "Zeroed / invalid slots"]], "deleted", (v) => { state = v; t.refresh(); }, "All records")), t.el);
  }]], el);
}

export async function fragmentDetection(el) {
  el.append(head("File Fragment Detection", "Identifies and extracts contiguous and fragmented unallocated disk blocks, analyzes byte entropy, identifies damaged/uncertain clusters, and verifies cluster boundaries."));
  if (!needRun(el, "detected fragments")) return;
  const run = await api("/runs/" + ctx.runId), s = run.summary;
  el.append(h("div", { class: "grid g4" },
    kpi("Unallocated Fragments", fmtNum(s.fragments || 0), "extracted blocks"),
    kpi("Active Model", run.model_version || "trained", "boundary classifier"),
    kpi("Carved Files", fmtNum(s.carved || 0), "contiguous streams"),
    kpi("MFT Reconstructed", fmtNum(s.recovered_from_mft || 0), "fragmented files")
  ));

  const f = { label: "", min: "", dam: "", q: "" };
  const t_ = dataTable({
    pageSize: 50,
    columns: [
      { label: "Offset", sort: "offset", render: (r) => h("span", { class: "mono" }, "0x" + r.offset.toString(16)) },
      { label: "Length", sort: "length", render: (r) => fmtBytes(r.length) },
      { label: "Blocks", sort: "n_blocks", key: "n_blocks" },
      { label: "Detected Class", sort: "label", render: (r) => badge(r.label, r.label === "unknown" ? "warn" : r.label === "encrypted" ? "bad" : "info") },
      { label: "Confidence", sort: "confidence", render: (r) => h("div", { style: "min-width:110px" }, r.confidence.toFixed(3), h("div", { class: "bar" }, h("i", { style: `width:${r.confidence * 100}%` }))) },
      { label: "Top-3 Probabilities", render: (r) => h("span", { class: "mut" }, (r.top3 || []).map((x) => `${x[0]} ${x[1].toFixed(2)}`).join(" · ")) },
      { label: "Damaged / Uncertain", render: (r) => r.damaged ? badge("yes", "warn") : badge("clean", "ok") },
      { label: "SHA-256 Digest", render: (r) => hashCell(r.sha256) }
    ],
    load: (p) => api(`/runs/${ctx.runId}/fragments` + qs({ ...p, label: f.label, min_conf: f.min, damaged: f.dam })),
    emptyText: "No fragments detected: unallocated space may be zeroed or no fragments match the active filter."
  });

  el.append(
    h("h2", { style: "margin:18px 0 8px" }, `Detected Raw Fragments in Unallocated Space — Run #${ctx.runId}`),
    h("div", { class: "tools" },
      select(["", "text", "jpeg", "png", "pdf", "zip", "executable", "sqlite", "gzip", "encrypted", "unknown", "uniform_fill"], "", (v) => { f.label = v; t_.refresh(); }, "All classes"),
      select([["", "Any confidence"], ["0.5", "≥ 0.50"], ["0.7", "≥ 0.70"], ["0.9", "≥ 0.90"]], "", (v) => { f.min = v; t_.refresh(); }),
      select([["", "All fragments"], ["1", "Damaged / uncertain only"]], "", (v) => { f.dam = v; t_.refresh(); })
    ),
    t_.el
  );
}

export async function classification(el) {
  el.append(head("ML-Based Artifact Classification", "Classifies 4 KiB raw evidence fragments and extracted artifacts using trained machine learning models (Random Forest, SVM RBF, Logistic Regression). Unknown threshold rejection prevents misclassifying corrupted data."));
  const models = (await api("/ml/models")).items, active = models.find((m) => m.active);
  if (!active) { el.append(h("div", { class: "card" }, empty("No trained model", h("span", {}, "Run ", h("code", {}, "python -m ml.train"), " in the project folder, then restart the server.")))); return; }
  const met = await api(`/ml/models/${active.version}/metrics`), t = met.selected_test;
  el.append(h("div", { class: "grid g4" }, kpi("Active model", met.algorithm.replace("_", " "), active.version), kpi("Held-out accuracy", pct(t.accuracy), "split by source file"), kpi("Macro F1", pct(t.macro_f1), `precision ${pct(t.macro_precision)} · recall ${pct(t.macro_recall)}`), kpi("Unknown threshold", met.unknown_threshold, t.with_unknown_threshold ? `coverage ${pct(t.with_unknown_threshold.coverage)}` : "")));
  // classify tool
  const out = h("div", { style: "margin-top:12px" }), file = h("input", { type: "file" });
  const go = h("button", { class: "btn p", onclick: async () => { if (!file.files[0]) return toast("Choose a file", "err"); const f = new FormData(); f.append("file", file.files[0]); go.disabled = true; try { const r = await api("/ml/classify", { method: "POST", form: f }); out.innerHTML = ""; out.append(kv({ "Model": r.model_version, "Input SHA-256": r.input_sha256, "Blocks": r.n_blocks, "Majority class": h("b", {}, r.majority) }), h("div", { style: "margin-top:10px" }, donut(Object.entries(r.label_counts).map(([label, value], i) => ({ label, value, color: label === "unknown" ? "#64748b" : color(i) }))))); hist.reload(); } catch (e) { toast(e.message, "err"); } go.disabled = false; } }, "Classify");
  el.append(h("div", { class: "card", style: "margin-top:14px" }, h("h2", {}, "Classify a file or fragment"), h("div", { class: "row" }, file, go), out));
  if (ctx.runId) {
    const f = { label: "", min: "", dam: "" };
    const run = await api("/runs/" + ctx.runId);
    el.append(h("h2", { style: "margin:18px 0 8px" }, `Fragments in unallocated space — run #${ctx.runId}`, h("span", { class: "mut", style: "font-weight:400" }, `  (model ${run.model_version || "none"})`)));
    const t_ = dataTable({
      columns: [{ label: "Offset", sort: "offset", render: (r) => h("span", { class: "mono" }, "0x" + r.offset.toString(16)) }, { label: "Length", sort: "length", render: (r) => fmtBytes(r.length) }, { label: "Blocks", sort: "n_blocks", key: "n_blocks" },
      { label: "Class", sort: "label", render: (r) => badge(r.label, r.label === "unknown" ? "warn" : r.label === "encrypted" ? "bad" : "info") }, { label: "Confidence", sort: "confidence", render: (r) => h("div", { style: "min-width:110px" }, r.confidence.toFixed(3), h("div", { class: "bar" }, h("i", { style: `width:${r.confidence * 100}%` }))) },
      { label: "Top-3", render: (r) => h("span", { class: "mut" }, r.top3.map((x) => `${x[0]} ${x[1].toFixed(2)}`).join(" · ")) }, { label: "Damaged/uncertain", render: (r) => r.damaged ? badge("yes", "warn") : "" }, { label: "SHA-256", render: (r) => hashCell(r.sha256) }],
      load: (p) => api(`/runs/${ctx.runId}/fragments` + qs({ ...p, label: f.label, min_conf: f.min, damaged: f.dam })), emptyText: "No fragments: either no unallocated data was found or no model was available."
    });
    el.append(h("div", { class: "tools" }, select(["text", "jpeg", "png", "pdf", "zip", "executable", "sqlite", "gzip", "encrypted", "unknown", "uniform_fill"], "", (v) => { f.label = v; t_.refresh(); }, "All classes"), select([["0.5", "≥ 0.5"], ["0.7", "≥ 0.7"], ["0.9", "≥ 0.9"]], "", (v) => { f.min = v; t_.refresh(); }, "Any confidence"), select([["1", "Damaged / uncertain only"]], "", (v) => { f.dam = v; t_.refresh(); }, "All fragments")), t_.el);
  }
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Prediction history"));
  const hist = dataTable({ pageSize: 15, columns: [{ label: "Time", render: (r) => ts(r.created_at) }, { label: "Source", key: "source" }, { label: "Label", render: (r) => badge(r.label, r.label === "unknown" ? "warn" : "info") }, { label: "Conf.", render: (r) => r.confidence.toFixed(3) }, { label: "Model", key: "model_version", cls: "mono" }, { label: "Input SHA-256", render: (r) => hashCell(r.input_sha256) }], load: (p) => api("/ml/predictions" + qs(p)), emptyText: "No manual predictions yet." });
  el.append(hist.el);
}

export async function artifactAnalysis(el) {
  el.append(head("Artifact Feature Extraction & Metadata Analysis", "Comprehensive metadata extraction across NTFS file system structures ($MFT $STANDARD_INFORMATION and $FILE_NAME attributes), USN Change Journal, event log records, and byte-level feature vectors."));
  if (!needRun(el, "extracted artifacts")) return;
  const run = await api("/runs/" + ctx.runId), s = run.summary;

  el.append(h("div", { class: "grid g4" },
    kpi("MFT Record Slots", fmtNum(s.mft_records || 0), `${fmtNum(s.valid_records || 0)} valid`),
    kpi("Deleted File Records", fmtNum(s.deleted_files || 0), "recovered via run lists"),
    kpi("Carved Files", fmtNum(s.carved || 0), "signature verified"),
    kpi("Indicators Extracted", fmtNum(s.indicators || 0), "rule-evaluated")
  ));

  tabs([
    ["NTFS $MFT Metadata ($SI / $FN)", () => {
      let q = "", state = "";
      const t = dataTable({
        pageSize: 50,
        columns: [
          { label: "Record #", sort: "record_no", key: "record_no" },
          { label: "File Path / Name", sort: "path", render: (r) => r.path || h("span", { class: "mut" }, r.slot_state === "zeroed" ? "(zeroed record slot)" : r.slot_state === "invalid" ? "(invalid slot)" : "(unnamed)") },
          { label: "State", render: (r) => r.slot_state !== "record" ? badge(r.slot_state, "warn") : r.in_use ? badge("in use", "ok") : badge("deleted", "bad") },
          { label: "Allocated Size", sort: "size", render: (r) => fmtBytes(r.size) },
          { label: "Signature", key: "signature" },
          { label: "$SI Modified (UTC)", sort: "si_m", render: (r) => h("span", { class: "mono" }, ts(r.si_m)) },
          { label: "$FN Modified (UTC)", sort: "fn_m", render: (r) => h("span", { class: "mono" }, ts(r.fn_m)) },
          { label: "Content SHA-256", render: (r) => hashCell(r.content_sha256) }
        ],
        load: (p) => api(`/runs/${ctx.runId}/mft` + qs({ ...p, q, state })),
        emptyText: "No MFT records match the filter."
      });
      return h("div", {},
        h("div", { class: "tools" },
          searchBox((v) => { q = v; t.refresh(); }, "Search MFT path or file name…"),
          select([["", "All records"], ["deleted", "Deleted records only"], ["active", "Active records only"], ["zeroed", "Zeroed slots only"]], "", (v) => { state = v; t.refresh(); })
        ),
        t.el
      );
    }],
    ["Artifact Timeline Metadata", () => {
      const t = dataTable({
        pageSize: 50,
        columns: [
          { label: "Time (UTC)", render: (e) => h("span", { class: "mono nowrap" }, ts(e.time_utc)) },
          { label: "Source", render: (e) => badge(e.source, "mut") },
          { label: "Category", render: (e) => badge(e.category, { anti_forensic: "bad", ransomware: "warn", execution: "info", logs: "info", deleted: "mut", filesystem: "mut" }[e.category]) },
          { label: "Event Type", key: "event_type" },
          { label: "Extracted Description", render: (e) => h("span", { style: e.reliable ? "" : "opacity:.65;text-decoration:line-through" }, e.description) },
          { label: "Integrity Flag", render: (e) => e.anomaly ? badge(e.reliable ? "anomaly" : "unreliable $SI", e.reliable ? "warn" : "bad") : badge("normal", "ok") }
        ],
        load: (p) => api(`/runs/${ctx.runId}/timeline` + qs(p)),
        emptyText: "No artifact events recorded."
      });
      return h("div", {}, t.el);
    }]
  ], el);
}

export async function antiForensics(el) {
  el.append(head("Anti-Forensic Indicator Detection", "Explainable rule-based indicators. Each shows its evidence source, reason, severity, confidence and review status. Indicators are leads — benign explanations are listed — and nothing is confirmed until an analyst reviews it."));
  if (!needRun(el, "indicators")) return;
  const run = await api("/runs/" + ctx.runId), s = run.summary, d = await api("/dashboard" + qs({ case_id: ctx.caseId }));
  el.append(h("div", { class: "grid g3" }, h("div", { class: "card" }, h("h3", {}, "Research anti-forensic indicator score"), gauge(s.anti_forensic_score, "Aggregate of non-dismissed indicators at analysis time"), h("p", { class: "mut", style: "margin:8px 0 0;font-size:12px" }, "A scoring heuristic for triage — not a forensic conclusion.")),
    h("div", { class: "card" }, h("h3", {}, "By technique"), barChart(d.indicators_by_technique.map((x) => ({ label: x.technique.replace(/_/g, " "), value: x.n })), { hgt: 190 })), h("div", { class: "card" }, h("h3", {}, "Review status"), donut(d.indicators_by_review.map((x) => ({ label: x.review_status, value: x.n, color: { confirmed: "#19A77A", dismissed: "#64748B", pending: "#F59E0B", needs_review: "#397EDB" }[x.review_status] }))))));
  const f = { technique: "", severity: "", review_status: "", min_conf: "", q: "" };
  const t = dataTable({
    pageSize: 25, columns: [
      { label: "Rule", sort: "rule_id", render: (i) => h("span", { class: "mono" }, i.rule_id) }, { label: "Technique", sort: "technique", render: (i) => i.technique.replace(/_/g, " ") }, { label: "Severity", sort: "severity", render: (i) => sevBadge(i.severity) },
      { label: "Confidence", sort: "confidence", render: (i) => h("div", { style: "min-width:90px" }, i.confidence.toFixed(2), h("div", { class: "bar" }, h("i", { style: `width:${i.confidence * 100}%` }))) }, { label: "Evidence source", render: (i) => h("span", { class: "mut" }, i.source) },
      { label: "Reason", render: (i) => i.reason.slice(0, 190) + (i.reason.length > 190 ? "…" : "") }, { label: "Location", render: (i) => h("span", { class: "mono" }, [i.record_no != null ? "rec " + i.record_no : "", i.path || ""].filter(Boolean).join(" ")) },
      { label: "Review", sort: null, render: (i) => statusBadge(i.review_status) }, { label: "", render: (i) => h("button", { class: "btn sm", onclick: () => detail(i) }, "Review") }],
    load: (p) => api(`/runs/${ctx.runId}/indicators` + qs({ ...p, ...f })), emptyText: "No indicators match these filters."
  });
  function detail(i) {
    const note = h("textarea", { rows: 2, placeholder: "Analyst note (stored in the audit trail)", style: "width:100%" }, i.reviewer_note || "");
    const set = (st) => async () => { try { await api("/indicators/" + i.id, { method: "PATCH", body: { review_status: st, note: note.value } }); toast("Marked " + st, "ok"); m.remove(); t.reload(); } catch (e) { toast(e.message, "err"); } };
    const m = modal(`${i.rule_id} — ${i.technique.replace(/_/g, " ")}`, h("div", {}, kv({ Severity: sevBadge(i.severity), Confidence: i.confidence.toFixed(3), "Evidence source": i.source, "Detection reason": i.reason, "Possible benign explanations": i.benign_explanations || "—", "MFT record": i.record_no, "Byte offset": i.offset != null ? `${i.offset} (0x${i.offset.toString(16)})` : "—", Path: i.path, "Event time": i.event_time, Review: statusBadge(i.review_status), "Supporting values": h("pre", { class: "mono", style: "margin:0;white-space:pre-wrap" }, JSON.stringify(i.features, null, 1)) }), h("div", { style: "margin-top:12px" }, note)),
      [h("button", { class: "btn p", onclick: set("confirmed") }, "Confirm"), h("button", { class: "btn", onclick: set("needs_review") }, "Needs review"), h("button", { class: "btn d", onclick: set("dismissed") }, "Dismiss as benign")]);
  }
  el.append(h("div", { class: "tools", style: "margin-top:14px" }, searchBox((v) => { f.q = v; t.refresh(); }, "Search reason, path, rule…"),
    select(["timestamp_manipulation", "log_clearing", "file_wiping", "evidence_destruction", "mft_record_wipe", "journal_tampering", "metadata_inconsistency"], "", (v) => { f.technique = v; t.refresh(); }, "All techniques"), select(["high", "medium", "low", "info"], "", (v) => { f.severity = v; t.refresh(); }, "All severities"),
    select(["pending", "needs_review", "confirmed", "dismissed"], "", (v) => { f.review_status = v; t.refresh(); }, "All review states"), select([["0.5", "≥ 0.5"], ["0.7", "≥ 0.7"], ["0.85", "≥ 0.85"]], "", (v) => { f.min_conf = v; t.refresh(); }, "Any confidence"),
    h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/indicators/export.csv`) }, "Export CSV")), t.el);
}

export async function ransomware(el) {
  el.append(head("Ransomware Artefact Correlation", "Artefacts linked by explicit evidence-bearing relationships. The score is a research indicator and not a determination that ransomware occurred."));
  if (!needRun(el, "artefacts")) return;
  const r = await api(`/runs/${ctx.runId}/ransomware`), A = r.artifacts, E = r.edges;
  const comp = r.components || {};
  el.append(h("div", { class: "grid g2" }, h("div", { class: "card" }, h("h3", {}, "Ransomware-related indicator score"), gauge(r.score, "Weighted category evidence"), h("div", { style: "margin-top:12px" }, Object.entries(comp).map(([k, v]) => h("div", { class: "row", style: "justify-content:space-between;font-size:12px;margin:3px 0" }, h("span", { class: "mut" }, k), h("span", {}, v.toFixed(2)))))),
    h("div", { class: "card" }, h("h3", {}, "Artefacts by type"), barChart(Object.entries(A.reduce((o, a) => ((o[a.type] = (o[a.type] || 0) + 1), o), {})).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v })), { hgt: 190 }))));
  // graph
  const bulk = new Set(["encrypted_file", "deleted_original"]), nodes = {}, lanes = ["suspicious_executable", "execution_trace", "process_event", "service_install", "recovery_inhibition", "mass_modification", "suspicious_extension", "GROUP:encrypted_file", "GROUP:deleted_original", "ransom_note"];
  A.filter((a) => !bulk.has(a.type)).forEach((a) => (nodes[a.akey] = { id: a.akey, label: a.label, type: a.type, lane: lanes.indexOf(a.type) }));
  const ne = A.filter((a) => a.type === "encrypted_file").length, nd = A.filter((a) => a.type === "deleted_original").length;
  if (ne) nodes["GROUP:encrypted_file"] = { id: "GROUP:encrypted_file", label: ne + " encrypted files", type: "encrypted_file", lane: 7 };
  if (nd) nodes["GROUP:deleted_original"] = { id: "GROUP:deleted_original", label: nd + " deleted originals", type: "deleted_original", lane: 8 };
  const map = (k) => (k.startsWith("encrypted_file:") ? "GROUP:encrypted_file" : k.startsWith("deleted_original:") ? "GROUP:deleted_original" : k);
  const seen = new Set(), ge = [];
  E.forEach((e) => { const s = map(e.src), d = map(e.dst), k = s + "|" + d + "|" + e.relation; if (nodes[s] && nodes[d] && s !== d && !seen.has(k)) { seen.add(k); ge.push({ s, d, rel: e.relation, ev: e.evidence_text }); } });
  const used = lanes.map((_, i) => Object.values(nodes).filter((n) => n.lane === i)).filter((l) => l.length), W = 1100, H = 440, pos = {};
  used.forEach((lane, li) => lane.forEach((n, ni) => (pos[n.id] = { x: 70 + li * ((W - 140) / Math.max(used.length - 1, 1)), y: 40 + (ni + 0.5) * ((H - 60) / lane.length) })));
  let svg = "";
  ge.forEach((e) => { const a = pos[e.s], b = pos[e.d]; if (a && b) svg += `<path d="M${a.x} ${a.y} C${(a.x + b.x) / 2} ${a.y} ${(a.x + b.x) / 2} ${b.y} ${b.x} ${b.y}" fill="none" stroke="#CBD5E1" stroke-width="1.6"><title>${esc(e.rel)}: ${esc(e.ev)}</title></path>`; });
  Object.values(nodes).forEach((n) => { const p = pos[n.id]; if (!p) return; const col = color(Math.max(n.lane, 0)); svg += `<g><circle cx="${p.x}" cy="${p.y}" r="9" fill="${col}"><title>${esc(n.type)}: ${esc(n.label)}</title></circle><text x="${p.x}" y="${p.y + 24}" text-anchor="middle" style="font-size:10px;fill:#17263D;font-weight:600">${esc(n.label.slice(0, 22))}</text></g>`; });
  const g = h("div", { class: "graph" }); g.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="100%">${svg}</svg>`;
  el.append(h("div", { class: "card", style: "margin-top:14px" }, h("h2", {}, "Artefact relationship graph"), h("p", { class: "mut", style: "margin:0 0 8px;font-size:12px" }, "Hover edges/nodes for the supporting evidence. Left→right roughly follows attack stages. Bulk files are grouped."), Object.keys(nodes).length ? g : empty("No ransomware artefacts identified in this run")));
  const f = { type: "" };
  const render = () => A.filter((a) => !f.type || a.type === f.type);
  const tb = h("tbody"), draw = () => { tb.innerHTML = ""; render().slice(0, 300).forEach((a) => tb.append(h("tr", {}, h("td", {}, badge(a.type.replace(/_/g, " "), "info")), h("td", {}, a.label), h("td", { class: "mono nowrap" }, ts(a.time_utc)), h("td", {}, a.confidence.toFixed(2)), h("td", { class: "mut" }, a.evidence_text), h("td", { class: "mono" }, a.path || ""), h("td", {}, statusBadge(a.review_status))))); };
  draw();
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Artefacts and supporting evidence"), h("div", { class: "tools" }, select([...new Set(A.map((a) => a.type))], "", (v) => { f.type = v; draw(); }, "All types")),
    h("div", { class: "card tight" }, h("div", { class: "tw" }, h("table", {}, h("thead", {}, h("tr", {}, ["Type", "Artefact", "Time (UTC)", "Conf.", "Why it was identified", "Path", "Review"].map((x) => h("th", {}, x)))), tb))));
  el.append(h("h2", { style: "margin:18px 0 8px" }, "Relationships"), h("div", { class: "card tight" }, h("div", { class: "tw" }, h("table", {}, h("thead", {}, h("tr", {}, ["From", "Relation", "To", "Evidence", "Strength"].map((x) => h("th", {}, x)))), h("tbody", {}, ge.map((e) => h("tr", {}, h("td", {}, nodes[e.s].label), h("td", {}, badge(e.rel.replace(/_/g, " "), "info")), h("td", {}, nodes[e.d].label), h("td", { class: "mut" }, e.ev), h("td", {}, (E.find((x) => map(x.src) === e.s && map(x.dst) === e.d && x.relation === e.rel) || {}).score))))))));
}

export async function timeline(el) {
  el.append(head("Integrated Timeline", "File-system ($SI/$FN), USN journal, event-log, ransomware and anti-forensic events normalised to UTC. Events from records with timestamp-manipulation indicators are marked unreliable."));
  if (!needRun(el, "the timeline")) return;
  const cs = ctx.cases.find((c) => c.id === ctx.caseId), f = { source: "", category: "", q: "", start: "", end: "", anomaly: "", hide_si: "", tz: (cs && cs.timezone) || "UTC" };
  const chart = h("div", { class: "card" }), box = h("div");
  const t = dataTable({
    pageSize: 100, columns: [{ label: "Time (UTC)", render: (e) => h("span", { class: "mono nowrap" }, ts(e.time_utc)) }, { label: "Local (" + f.tz + ")", render: (e) => e.time_local ? h("span", { class: "mono nowrap mut" }, e.time_local) : "" },
    { label: "Source", render: (e) => badge(e.source, "mut") }, { label: "Category", render: (e) => badge(e.category, { anti_forensic: "bad", ransomware: "warn", execution: "info", logs: "info", deleted: "mut", filesystem: "mut" }[e.category]) }, { label: "Type", key: "event_type" },
    { label: "Event", render: (e) => h("span", { style: e.reliable ? "" : "opacity:.65;text-decoration:line-through" }, e.description) }, { label: "Flags", render: (e) => e.anomaly ? h("span", { title: e.anomaly_reason }, badge(e.reliable ? "anomaly" : "unreliable $SI", e.reliable ? "warn" : "bad")) : "" }],
    load: async (p) => { const r = await api(`/runs/${ctx.runId}/timeline` + qs({ ...p, ...f, dir: p.dir })); const cats = ["filesystem", "deleted", "logs", "execution", "ransomware", "anti_forensic"], cc = ["#64748B", "#19A77A", "#397EDB", "#2166CC", "#F59E0B", "#DC2626"]; chart.replaceChildren(h("h2", {}, "Event density by hour (current filter)"), stackedTimeline(r.histogram.map((x) => ({ x: x.hour.replace("T", " "), cat: x.category, n: x.n })), cats.map((k, i) => ({ key: k, color: cc[i] })))); return r; }, emptyText: "No events match the filter."
  });
  const d = (type, k, label) => h("label", { class: "mut", style: "display:flex;gap:6px;align-items:center" }, h("input", { type, onchange: (e) => { f[k] = e.target.checked ? "1" : ""; t.refresh(); } }), label);
  el.append(h("div", { class: "tools" }, searchBox((v) => { f.q = v; t.refresh(); }, "Search events…"), select(["mft_si", "mft_fn", "usn", "eventlog", "indicator", "ransomware", "network_pcap", "memory_dump", "archive", "file"], "", (v) => { f.source = v; t.refresh(); }, "All sources"), select(["filesystem", "deleted", "logs", "execution", "ransomware", "anti_forensic"], "", (v) => { f.category = v; t.refresh(); }, "All categories"),
    h("input", { type: "datetime-local", title: "from (UTC)", onchange: (e) => { f.start = e.target.value ? e.target.value + ":00" : ""; t.refresh(); } }), h("input", { type: "datetime-local", title: "to (UTC)", onchange: (e) => { f.end = e.target.value ? e.target.value + ":59" : ""; t.refresh(); } }),
    h("input", { value: f.tz, title: "Display timezone (IANA name)", style: "width:150px", onchange: (e) => { f.tz = e.target.value; t.refresh(); } }), d("checkbox", "anomaly", "Anomalies only"), d("checkbox", "hide_si", "Hide $SI events"),
    h("a", { class: "btn sm", href: downloadUrl(`/runs/${ctx.runId}/timeline/export.csv`) }, "Export CSV")), chart, h("div", { style: "height:12px" }), t.el);
}

export async function investigationAnalysis(el) {
  el.append(head("Investigation Analysis", "Integrated post-attack forensic analysis: Anti-Forensic Technique Detection, Ransomware Artifact Correlation, and Multi-Source Investigation Timeline."));
  if (!needRun(el, "investigation analysis")) return;
  tabs([
    ["Anti-Forensic Detection", () => {
      const container = h("div");
      antiForensics(container);
      return container;
    }],
    ["Ransomware Correlation", () => {
      const container = h("div");
      ransomware(container);
      return container;
    }],
    ["Investigation Timeline", () => {
      const container = h("div");
      timeline(container);
      return container;
    }]
  ], el);
}

export async function ransomwareCorrelationTimeline(el) {
  el.append(head("Ransomware Evidence Correlation & Timeline", "Correlates evidence-bearing ransomware artifacts into an attack progression graph, and constructs a multi-source normalized investigation timeline with anomaly detection."));
  if (!needRun(el, "ransomware evidence correlation")) return;
  tabs([
    ["Ransomware Evidence Correlation", () => {
      const container = h("div");
      ransomware(container);
      return container;
    }],
    ["Integrated Investigation Timeline", () => {
      const container = h("div");
      timeline(container);
      return container;
    }]
  ], el);
}

export const fileRecovery = carving;
export const mlClassification = classification;
export const forensicTimeline = timeline;
export const antiForensicAnalysis = antiForensics;
export const ransomwareCorrelation = ransomware;

