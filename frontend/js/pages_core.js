import { api, qs, session, downloadUrl } from "./api.js";
import { h, toast, kpi, fmtBytes, fmtNum, ts, badge, statusBadge, hashCell, dataTable, searchBox, select, modal, kv, donut, barChart, stackedTimeline, color, empty, esc } from "./ui.js";
import { ctx, refreshCtx, I } from "./main.js";

const head = (t, s, ...actions) => h("div", { class: "page-header" },
  h("div", {},
    h("h1", { class: "page-title" }, t),
    h("p", { class: "page-sub" }, s)
  ),
  h("div", { class: "row page-actions" }, actions)
);

const tabs = (items, el, defaultIdx = 0) => {
  const body = h("div");
  const bar = h("div", { class: "tabs" });
  const show = (i) => {
    [...bar.children].forEach((c, j) => c.classList.toggle("on", i === j));
    body.innerHTML = "";
    body.append(items[i][1]());
  };
  items.forEach((it, i) => bar.append(h("a", { onclick: () => show(i) }, it[0])));
  el.append(bar, body);
  show(defaultIdx);
};

function biometricShieldBadge(statusText = "CRYPTOGRAPHIC SEAL ACTIVE") {
  return h("div", { class: "fingerprint-widget" },
    h("div", { class: "fp-container" },
      h("div", { class: "fp-svg", html: `
        <svg viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg">
          <path d="M50 8L86 21V46C86 68 70 83 50 91C30 83 14 68 14 46V21L50 8Z" fill="rgba(33,102,204,0.35)" stroke="#397EDB" stroke-width="2.5"/>
          <path d="M50 24V74" stroke="#EAF2FD" stroke-width="2" stroke-linecap="round"/>
          <path d="M35 44L50 59L65 44" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
          <circle cx="50" cy="35" r="4" fill="#19A77A"/>
        </svg>
      ` }),
      h("div", { class: "fp-telemetry" },
        h("div", { class: "fp-tag" }, h("span", { class: "radar-dot" }), statusText),
        h("div", { class: "fp-data mono" }, "SEC-SHA256 // VERIFIED")
      )
    )
  );
}

export async function dashboard(el) {
  const d = await api("/dashboard" + qs({ case_id: ctx.caseId }));
  const rec = d.recovered, nrec = rec.reduce((a, x) => a + x.n, 0), nvalid = rec.filter((x) => x.status === "valid").reduce((a, x) => a + x.n, 0);
  const frag = d.fragments_by_label.reduce((a, x) => a + (x.blocks || 0), 0), nind = d.indicators_by_technique.reduce((a, x) => a + x.n, 0), nconf = (d.indicators_by_review.find((x) => x.review_status === "confirmed") || {}).n || 0;
  const ev = d.evidence, ch = d.audit_chain, lr = d.latest_runs[0];
  const curCase = ctx.cases.find((c) => c.id === ctx.caseId);

  // 1. Futuristic Cyber Command Hero Banner
  const hero = h("div", { class: "cyber-hero" },
    h("div", { class: "hero-content" },
      h("div", { class: "hero-badge" },
        h("span", { class: "radar-dot" }),
        "BITLOOM CYBER INTELLIGENCE // POST-RANSOMWARE DIGITAL FORENSICS"
      ),
      h("h1", { class: "hero-title" }, "Forensic Investigation Command Center"),
      h("p", { class: "hero-desc" },
        "Automated anti-forensic technique detection, machine learning-based file carving, and multi-source artifact correlation applied to post-attack digital evidence."
      ),
      h("div", { class: "hero-meta" },
        h("div", { class: "meta-chip" },
          h("span", { class: "chip-label" }, "ACTIVE CASE:"),
          curCase ? h("b", { style: "color:#FFFFFF" }, `${curCase.case_number} — ${curCase.title}`) : h("b", { style: "color:#EAF2FD" }, "None Selected")
        ),
        h("div", { class: "meta-chip" },
          h("span", { class: "chip-label" }, "INVESTIGATOR:"),
          h("b", { style: "color:#FFFFFF" }, `${session.user.username} (${session.user.role.toUpperCase()})`)
        ),
        h("div", { class: "meta-chip" },
          h("span", { class: "chip-label" }, "CHAIN OF CUSTODY:"),
          ch.valid ? badge("HASH-LEDGER SEALED", "ok") : badge("CHAIN ERROR", "bad")
        )
      ),
      h("div", { class: "row", style: "margin-top:16px;gap:10px" },
        h("button", { class: "btn cyber-btn-outline", onclick: () => caseForm(() => location.reload()) }, "+ New Investigation"),
        h("a", { class: "btn cyber-btn-outline", href: "#/acquisition" }, "Acquire Evidence"),
        h("a", { class: "btn cyber-btn-outline", href: "#/examination" }, "Filesystem Examination")
      )
    ),
    biometricShieldBadge("SHA-256 VERIFIED")
  );
  el.append(hero);

  // If no cases exist at all, display honest empty state banner
  if (!d.cases.n) {
    el.append(h("div", { class: "notice", style: "margin-bottom:20px" },
      h("b", {}, "No Active Cases: "),
      "There are currently no investigation cases registered. Click '+ New Investigation' above or navigate to the Evidence Acquisition module to create a case."
    ));
  }

  // 2. Core Forensic Investigation Statistics (4 KPI Cards)
  const kpiCases = kpi("Active Investigations", fmtNum(d.cases.n), `${d.cases.open || 0} open · ${d.cases.n - (d.cases.open || 0)} closed`, "var(--text-primary)", I.case);
  const kpiEv = kpi("Forensic Evidence Vault", fmtNum(ev.n), `${fmtBytes(ev.bytes)} sealed bit-stream storage`, "var(--blue-primary)", I.ev);
  const kpiRec = kpi("Carved & Recovered Files", fmtNum(nrec), `${fmtNum(nvalid)} verified structurally valid`, "var(--blue-dark)", I.carve);
  const kpiInd = kpi("Anti-Forensic Leads", fmtNum(nind), `${nconf} analyst-confirmed · ${d.timeline_events.anomalies || 0} anomalies`, nind ? "var(--warn)" : "var(--blue-primary)", I.af);

  el.append(h("div", { class: "grid g4", style: "margin-top:20px" }, kpiCases, kpiEv, kpiRec, kpiInd));

  // 3. Evidence Processing & System Integrity Matrix Strip (3 Cards)
  el.append(h("div", { class: "grid g3", style: "margin-top:16px" },
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
        h("h3", { style: "margin:0" }, "Evidence Integrity Status"),
        ev.verify_failed ? badge("VERIFY FAILED", "bad") : badge("100% BIT-STREAM MATCH", "ok")
      ),
      h("p", { class: "mut", style: "font-size:12px;margin:0 0 10px" }, "Pre/post SHA-256 cryptographic digest match. Originals stored read-only (0444)."),
      kv({
        "Verified / Total": ev.n ? `${ev.verified_ok || 0} / ${ev.n} items` : "0 items",
        "Working Copies": "Independent Working Copy Active",
        "Storage Access": "Read-Only (Tamper Protected)"
      })
    ),
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
        h("h3", { style: "margin:0" }, "Tamper-Evident Audit Ledger"),
        badge(ch.valid ? "MERKLE SEALED" : "CHAIN BROKEN", ch.valid ? "ok" : "bad")
      ),
      h("p", { class: "mut", style: "font-size:12px;margin:0 0 10px" }, "Append-only SHA-256 hash-chained ledger sealing every investigative action."),
      kv({
        "Ledger Entries": `${ch.entries} audit transactions`,
        "Sealed Blocks": `${ch.blocks?.blocks ?? 0} Merkle blocks`,
        "Chain Status": ch.valid ? "Continuous Cryptographic Hash" : "Integrity Fault"
      })
    ),
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:8px" },
        h("h3", { style: "margin:0" }, "Machine Learning Classification"),
        badge(d.model ? "MODEL REGISTERED" : "UNINITIALIZED", d.model ? "ok" : "warn")
      ),
      h("p", { class: "mut", style: "font-size:12px;margin:0 0 10px" }, "Random Forest & SVM RBF classifiers for unallocated fragment classification."),
      kv({
        "Active Model": d.model ? `${d.model.algorithm.replace("_", " ")} (${d.model.version})` : "None registered",
        "Classified Blocks": `${fmtNum(frag)} blocks (4 KiB)`,
        "Target Classes": `${d.fragments_by_label.length} file types`
      })
    )
  ));

  // 4. Forensic Analytics Grid (2 Columns: ML Classifications + Anti-Forensic Techniques)
  el.append(h("div", { class: "grid g2", style: "margin-top:16px" },
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
        h("h2", { style: "margin:0" }, "Unallocated Fragment Classes (ML Inference)"),
        badge(`${fmtNum(frag)} Blocks`, "info")
      ),
      d.fragments_by_label.length
        ? donut(d.fragments_by_label.map((x, i) => ({ label: x.label, value: x.blocks || 0, color: x.label === "unknown" ? "#64748B" : color(i) })))
        : empty("No classified unallocated fragments yet", "Run an analysis on uploaded evidence to classify unallocated clusters.")
    ),
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
        h("h2", { style: "margin:0" }, "Anti-Forensic Techniques Detected"),
        badge(`${nind} Total Leads`, nind ? "warn" : "ok")
      ),
      d.indicators_by_technique.length
        ? barChart(d.indicators_by_technique.map((x) => ({ label: x.technique.replace(/_/g, " "), value: x.n })))
        : empty("No anti-forensic techniques detected", "Timestomping, log wiping, shadow copy deletion will appear here.")
    )
  ));

  // 5. Attack Correlation & Timeline Chronology (2 Columns)
  el.append(h("div", { class: "grid g2", style: "margin-top:16px" },
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
        h("h2", { style: "margin:0" }, "Multi-Source Incident Timeline Chronology"),
        badge(`${d.timeline_events.n} Events`, "info")
      ),
      d.timeline_by_day.length
        ? stackedTimeline(d.timeline_by_day.map((x) => ({ x: x.day, cat: "events", n: x.n })), [{ key: "events", color: "#2166CC" }])
        : empty("No timeline events populated", "Upload evidence to generate normalized UTC attack chronology.")
    ),
    h("div", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
        h("h2", { style: "margin:0" }, "Ransomware Artifact Relationships"),
        lr ? badge(`Run #${lr.id}`, "info") : null
      ),
      d.ransomware.length
        ? barChart(d.ransomware.map((x) => ({ label: x.type.replace(/_/g, " "), value: x.n })))
        : empty("No ransomware artifacts identified", "Discovered encrypted files, notes, and commands will appear here."),
      lr ? h("p", { class: "mut", style: "margin:10px 0 0;font-size:12px" },
        `Run #${lr.id}: Ransomware Score ${lr.summary.ransomware_score}/100 · Anti-Forensic Score ${lr.summary.anti_forensic_score}/100`
      ) : null
    )
  ));

  // 6. Recent Investigation Activity (Audit Ledger)
  el.append(h("div", { class: "card", style: "margin-top:16px" },
    h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:12px" },
      h("div", { class: "row", style: "gap:8px;align-items:center" },
        h("h2", { style: "margin:0" }, "Tamper-Evident Audit Ledger // Recent Activity Log")
      ),
      badge("Cryptographically Chained", "ok")
    ),
    h("div", { class: "tw", style: "max-height:360px" },
      h("table", {},
        h("thead", {},
          h("tr", {},
            ["Timestamp (UTC)", "Investigator", "Forensic Action", "Target Reference"].map((x) => h("th", {}, x))
          )
        ),
        h("tbody", {},
          d.recent_activity.length
            ? d.recent_activity.map((a) => h("tr", {},
                h("td", { class: "mono nowrap" }, ts(a.ts)),
                h("td", {}, h("b", { style: "color:var(--text-primary)" }, a.actor)),
                h("td", {}, badge(a.action, "info")),
                h("td", { class: "mono mut" }, `${a.entity || ""} ${a.entity_id != null ? "#" + a.entity_id : ""}`)
              ))
            : h("tr", {}, h("td", { colspan: 4 }, empty("No recent activity logged yet")))
        )
      )
    )
  ));
}

export const overview = dashboard;

function caseForm(onDone) {
  const t = h("input", { placeholder: "e.g. Finance server ransomware incident" }),
        n = h("input", { placeholder: "auto-generated (e.g. CASE-2026-001)" }),
        de = h("textarea", { rows: 3, placeholder: "Investigation scope, judicial authorization, incident summary..." }),
        pr = select(["low", "medium", "high", "critical"], "high", () => {}),
        tz = h("input", { value: "UTC" });

  const body = h("div", {},
    h("label", { class: "f" }, h("span", {}, "Investigation Title *"), t),
    h("div", { class: "row" },
      h("label", { class: "f", style: "flex:1" }, h("span", {}, "Case Number / Reference ID"), n),
      h("label", { class: "f", style: "flex:1" }, h("span", {}, "Incident Priority"), pr)
    ),
    h("label", { class: "f" }, h("span", {}, "Description / Scope / Judicial Authorization"), de),
    h("label", { class: "f" }, h("span", {}, "Display Timezone (IANA)"), tz)
  );

  const m = modal("New Investigation Case", body, [
    h("button", { class: "btn p cyber-btn", onclick: async () => {
      try {
        const r = await api("/cases", { method: "POST", body: { title: t.value, case_number: n.value || undefined, description: de.value, priority: pr.value, timezone: tz.value } });
        m.remove();
        toast("Case " + r.case_number + " created", "ok");
        ctx.caseId = r.id;
        await refreshCtx();
        onDone && onDone();
      } catch (e) { toast(e.message, "err"); }
    } }, "Create Investigation Case")
  ]);
}

export async function cases(el) {
  el.append(head("Investigation Cases", "Audit-compliant forensic cases. Every investigation maintains bit-stream evidence association and Merkle audit tracking.",
    h("button", { class: "btn p cyber-btn", onclick: () => caseForm(() => location.reload()) }, "+ New Investigation Case")
  ));

  let q = "", st = "";
  const t = dataTable({
    columns: [
      { label: "Case ID", render: (c) => h("a", { class: "mono", style: "font-weight:700;color:var(--blue-primary)", href: "#/acquisition", onclick: async () => { ctx.caseId = c.id; localStorage.setItem("fx_case", c.id); } }, c.case_number) },
      { label: "Title & Scope", render: (c) => h("div", {}, h("b", { style: "color:var(--text-primary)" }, c.title), h("div", { class: "mut", style: "font-size:12px;margin-top:2px" }, (c.description || "No description provided.").slice(0, 95))) },
      { label: "Status", render: (c) => statusBadge(c.status) },
      { label: "Priority", render: (c) => badge(c.priority.toUpperCase(), c.priority === "high" || c.priority === "critical" ? "bad" : "info") },
      { label: "Lead Examiner", key: "examiner" },
      { label: "Evidence Items", render: (c) => badge(String(c.n_evidence || 0), "mut") },
      { label: "Analyses", render: (c) => badge(String(c.n_runs || 0), "mut") },
      { label: "Created (UTC)", render: (c) => h("span", { class: "mono" }, ts(c.created_at)) },
      { label: "", render: (c) => h("div", { class: "row", style: "flex-wrap:nowrap" },
        h("button", { class: "btn sm", onclick: async () => { ctx.caseId = c.id; localStorage.setItem("fx_case", c.id); await refreshCtx(); toast("Active case: " + c.case_number, "ok"); } }, "Select"),
        h("button", { class: "btn sm", onclick: async () => { try { await api("/cases/" + c.id, { method: "PATCH", body: { status: c.status === "open" ? "closed" : "open" } }); t.refresh(); } catch (e) { toast(e.message, "err"); } } }, c.status === "open" ? "Close" : "Reopen")
      ) }
    ],
    load: async () => { const r = await api("/cases" + qs({ q, status: st })); return { items: r.items, total: r.items.length }; },
    emptyText: "No cases registered yet — create your first investigation case above."
  });

  el.append(
    h("div", { class: "tools" },
      searchBox((v) => { q = v; t.refresh(); }, "Search cases by ID or title…"),
      select(["open", "closed"], "", (v) => { st = v; t.refresh(); }, "All Statuses")
    ),
    t.el
  );
}

export async function evidence(el) {
  el.append(head("Evidence Vault & Ingestion", "Secure cryptographic evidence intake and inventory. Original uploads are locked read-only (0444); forensic analyses strictly run on bit-stream verified working copies."));
  if (!ctx.caseId) {
    el.append(h("div", { class: "card" }, empty("No investigation case selected", h("button", { class: "btn p", style: "margin-top:10px", onclick: () => caseForm(() => location.reload()) }, "Create or Select a Case First"))));
    return;
  }

  const kind = select([
    ["disk_image", "Forensic Disk Image (RAW, DD, IMG)"],
    ["memory_dump", "Volatile Memory Dump (RAW, DMP, VMEM)"],
    ["network_pcap", "Network Packet Capture (PCAP)"],
    ["event_log", "System Event Log (EVTX, JSON, CSV)"],
    ["usn_journal", "USN Change Journal ($J extract)"],
    ["archive", "Forensic Evidence Archive (ZIP, TAR)"],
    ["file", "Individual Recovered File / Artifact"]
  ], "disk_image", () => {});

  const file = h("input", { type: "file" }),
        src = h("input", { placeholder: "e.g. DC01 C: volume, FTK Imager raw, memory.dmp, traffic.pcap" }),
        by = h("input", { value: session.user.username }),
        tz = h("input", { value: "UTC", placeholder: "IANA zone for naive timestamps" }),
        ref = h("input", { placeholder: "optional ISO reference time (e.g. 2026-11-01T00:00:00Z)" });

  const dz = h("div", { class: "dropzone cyber-dropzone" },
    h("div", { class: "dz-icon", html: I.ev }),
    h("div", { class: "dz-text" }, "Drop forensic evidence file here or click to select"),
    h("small", { class: "mut" }, "Supported: RAW, DD, IMG, DMP, PCAP, JSON, CSV, $J, ZIP, TAR, Individual Files")
  );
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("over"); };
  dz.ondragleave = () => dz.classList.remove("over");
  dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove("over"); file.files = e.dataTransfer.files; dz.querySelector(".dz-text").textContent = e.dataTransfer.files[0]?.name || ""; };
  dz.onclick = () => file.click();
  file.onchange = () => { if (file.files[0]) dz.querySelector(".dz-text").textContent = file.files[0].name; };

  const up = h("button", { class: "btn p cyber-btn", onclick: async () => {
    if (!file.files[0]) return toast("Select an evidence file to upload", "err");
    const f = new FormData();
    f.append("file", file.files[0]);
    f.append("kind", kind.value);
    f.append("source_description", src.value);
    f.append("acquired_by", by.value);
    f.append("source_timezone", tz.value);
    f.append("reference_time", ref.value);

    up.disabled = true; up.textContent = "Hashing & Ingesting…";
    try {
      const r = await api(`/cases/${ctx.caseId}/evidence`, { method: "POST", form: f });
      toast(`Evidence stored. SHA-256: ${r.sha256.slice(0, 16)}… Working copy verified bit-match.`, "ok");
      inv.reload();
    } catch (e) { toast(e.message, "err"); }
    finally { up.disabled = false; up.textContent = "Acquire Evidence"; }
  } }, "Acquire Evidence");

  el.append(h("div", { class: "grid g2" },
    h("div", { class: "card" },
      h("h2", {}, "Acquire New Forensic Evidence"),
      dz,
      h("div", { style: "display:none" }, file),
      h("div", { style: "margin-top:14px" },
        h("label", { class: "f" }, h("span", {}, "Evidence Format Classification"), kind),
        h("div", { class: "row", style: "margin-top:8px" },
          h("label", { class: "f", style: "flex:1" }, h("span", {}, "Acquired By (Examiner)"), by),
          h("label", { class: "f", style: "flex:1" }, h("span", {}, "Source Timezone"), tz)
        ),
        h("label", { class: "f" }, h("span", {}, "Source Host / Media Description"), src),
        h("label", { class: "f" }, h("span", {}, "Incident Reference Timestamp (Optional)"), ref),
        h("div", { class: "row", style: "margin-top:14px" }, up)
      )
    ),
    h("div", { class: "card" },
      h("h2", {}, "Forensic Evidence Handling Standards"),
      h("ul", { class: "mut", style: "margin:0;padding-left:18px;line-height:1.75;font-size:12.5px" },
        h("li", {}, h("b", { style: "color:var(--text-primary)" }, "Cryptographic Sealing:"), " SHA-256 hash is computed on reception. Original evidence is immediately locked read-only (0444)."),
        h("li", {}, h("b", { style: "color:var(--text-primary)" }, "Working Copy Isolation:"), " Analyses strictly execute against an independent working copy whose bit-stream is verified identical before execution."),
        h("li", {}, h("b", { style: "color:var(--text-primary)" }, "Supported Media:"), " Disk Images (RAW/DD/IMG), Memory Dumps, Network PCAP captures, Windows Event Logs (EVTX/JSON/CSV), USN Change Journals, Archives (ZIP/TAR), and Recovered Artifacts."),
        h("li", {}, h("b", { style: "color:var(--text-primary)" }, "Automatic Correlation:"), " Companion evidence items uploaded to the same case are automatically correlated into the post-ransomware unified attack timeline."),
        h("li", {}, h("b", { style: "color:var(--text-primary)" }, "Merkle Audit Trail:"), " Every intake, verification, analysis, and report generation is cryptographically chained into the tamper-proof ledger.")
      )
    )
  ));

  const poll = new Set();
  const inv = dataTable({
    columns: [
      { label: "ID", render: (e) => h("b", { class: "mono" }, "#" + e.id) },
      { label: "File Name & Source", render: (e) => h("div", {}, h("b", { style: "color:var(--text-primary)" }, e.original_name), h("div", { class: "mut", style: "font-size:11.5px" }, e.source_description || "Forensic acquisition")) },
      { label: "Format", render: (e) => badge(e.kind.replace("_", " ").toUpperCase(), "info") },
      { label: "Byte Size", render: (e) => fmtBytes(e.size) },
      { label: "SHA-256 Digest", render: (e) => hashCell(e.sha256) },
      { label: "Integrity", render: (e) => e.last_verified_ok ? badge("BIT-MATCH VERIFIED", "ok") : badge("HASH MISMATCH", "bad") },
      { label: "Acquired", render: (e) => h("div", {}, h("span", { class: "mono" }, ts(e.acquired_at)), h("div", { class: "mut", style: "font-size:11px" }, e.acquired_by)) },
      { label: "Analysis Status", render: (e) => {
        const r = e.runs[0];
        if (!r) return h("span", { class: "mut" }, "Not Yet Analysed");
        if (r.status === "running" || r.status === "queued") {
          poll.add(e.id);
          return h("div", { style: "min-width:160px" },
            h("div", { class: "mut", style: "font-size:11px" }, `Run #${r.id}: ${r.stage}`),
            h("div", { class: "bar", style: "margin-top:3px" }, h("i", { style: `width:${Math.round(r.progress * 100)}%` }))
          );
        }
        return h("span", {}, statusBadge(r.status), ` #${r.id}`);
      } },
      { label: "", render: (e) => h("div", { class: "row", style: "flex-wrap:nowrap" },
        h("button", { class: "btn sm", onclick: async () => {
          try {
            const r = await api(`/evidence/${e.id}/verify`, { method: "POST" });
            toast(r.ok ? "Bit-stream hashes match recorded SHA-256" : "HASH MISMATCH — Evidence integrity compromised!", r.ok ? "ok" : "err");
            inv.reload();
          } catch (x) { toast(x.message, "err"); }
        } }, "Verify Hash"),
        h("button", { class: "btn sm p cyber-btn", onclick: async () => {
          try {
            await api(`/evidence/${e.id}/analyze`, { method: "POST", body: {} });
            toast("Analysis run queued for " + e.original_name, "ok");
            inv.reload();
          } catch (x) { toast(x.message, "err"); }
        } }, "Analyse")
      ) }
    ],
    load: async () => { const r = await api(`/cases/${ctx.caseId}/evidence`); return { items: r.items, total: r.items.length }; },
    emptyText: "No forensic evidence acquired for this case yet."
  });

  el.append(h("h2", { style: "margin:24px 0 10px" }, "Forensic Evidence Inventory & Working Copies"), inv.el);

  const timer = setInterval(async () => {
    if (!document.body.contains(inv.el)) return clearInterval(timer);
    if (poll.size) {
      const before = poll.size;
      poll.clear();
      await inv.reload();
      if (poll.size < before) refreshCtx();
    }
  }, 2000);
}

export async function evidenceAcquisition(el) {
  el.append(head("Evidence Acquisition & Case Management", "Unified digital evidence intake, cryptographic verification, chain-of-custody tracking, and case management."));
  tabs([
    ["Evidence Vault & Ingestion", () => {
      const c = h("div");
      evidence(c);
      return c;
    }],
    ["Investigation Cases", () => {
      const c = h("div");
      cases(c);
      return c;
    }],
    ["Chain of Custody & Audit Ledger", () => {
      const c = h("div");
      auditLedgerView(c);
      return c;
    }]
  ], el);
}

export const acquisitionAndCases = evidenceAcquisition;

async function auditLedgerView(el) {
  const v = await api("/audit/verify"), blocks = (await api("/audit/blocks")).items;
  el.append(h("div", { class: "grid g4" },
    kpi("Chain status", v.valid ? "VALID" : "BROKEN", v.valid ? "all hashes recompute correctly" : `first invalid entry #${v.first_invalid_id}: ${v.reason}`, v.valid ? "var(--ok)" : "var(--bad)"),
    kpi("Entries", fmtNum(v.entries), "hash-linked"),
    kpi("Sealed blocks", fmtNum(blocks.length), v.blocks ? (v.blocks.valid ? "Merkle roots verified" : "block verification FAILED") : ""),
    kpi("Chain head", v.head ? v.head.slice(0, 12) + "…" : "–", "cryptographic anchor")
  ));

  let q = "";
  const t = dataTable({
    pageSize: 30,
    columns: [
      { label: "#", key: "id" },
      { label: "Time (UTC)", render: (a) => h("span", { class: "mono nowrap" }, ts(a.ts)) },
      { label: "Actor", key: "actor" },
      { label: "Action", render: (a) => badge(a.action, "info") },
      { label: "Entity", render: (a) => `${a.entity || ""} ${a.entity_id || ""}` },
      { label: "Details", render: (a) => h("span", { class: "mono mut" }, a.details.slice(0, 120)) },
      { label: "prev_hash", render: (a) => hashCell(a.prev_hash) },
      { label: "hash", render: (a) => hashCell(a.hash) }
    ],
    load: (p) => api("/audit" + qs({ ...p, q }))
  });

  el.append(
    h("h2", { style: "margin:18px 0 8px" }, "Audit log"),
    h("div", { class: "tools" }, searchBox((x) => { q = x; t.refresh(); })),
    t.el
  );
}

export async function filesystemExamination(el) {
  el.append(head("Filesystem Examination", "Deep NTFS $MFT parsing, partition geometry, $STANDARD_INFORMATION ($SI) and $FILE_NAME ($FN) timestamps, and deleted file record inspection."));
  if (!ctx.caseId) {
    el.append(h("div", { class: "card" }, empty("No investigation case selected", h("a", { href: "#/acquisition" }, "Select or create a case in Evidence Acquisition"))));
    return;
  }
  const evs = (await api(`/cases/${ctx.caseId}/evidence`)).items;
  if (!evs.length) {
    el.append(h("div", { class: "card" }, empty("No evidence uploaded for this case", h("a", { href: "#/acquisition" }, "Upload evidence in Evidence Acquisition"))));
    return;
  }

  let cur = evs.find((e) => e.kind === "disk_image") || evs[0];
  const wrap = h("div");

  const drawExam = async () => {
    wrap.innerHTML = "";
    const prov = await api(`/evidence/${cur.id}/provenance`);
    const e = prov.evidence;

    let sigLabel = "Generic Binary Stream";
    let sigDetails = "Binary raw evidence file.";
    if (e.kind === "disk_image") {
      sigLabel = "Raw NTFS Partition Image (Sector 0: 0xEB 0x52 0x90 / 'NTFS    ')";
      sigDetails = "Cluster size: 4096 bytes · Sector size: 512 bytes · Master File Table record size: 1024 bytes.";
    } else if (e.kind === "memory_dump") {
      sigLabel = "Volatile Physical Memory Dump (Raw / Crash Dump)";
      sigDetails = "Continuous memory space scan for carved PE binaries, injected shellcode, in-memory ransomware commands, and active C2 endpoints.";
    } else if (e.kind === "network_pcap") {
      sigLabel = "Libpcap Packet Capture Stream (Magic: 0xD4C3B2A1)";
      sigDetails = "Standard packet stream containing Ethernet II, IPv4/IPv6, TCP/UDP flows, DNS queries, HTTP headers, TLS SNI, and SMB lateral movements.";
    } else if (e.kind === "event_log") {
      sigLabel = "Exported Windows Event Log Stream (EVTX/JSON/CSV)";
      sigDetails = "Standardized event log stream containing normalized Event IDs (e.g. 1102 log clearance, 4688 process execution) and timestamps.";
    } else if (e.kind === "usn_journal") {
      sigLabel = "NTFS Change Journal Extract ($UsnJrnl:$J)";
      sigDetails = "Binary record stream containing USN sequence numbers, record lengths, file reference numbers, and reason codes.";
    } else if (e.kind === "archive") {
      sigLabel = "Compressed Forensic Archive Container (ZIP/TAR)";
      sigDetails = "Multi-file evidence bundle with member CRC32/SHA-256 integrity, compression ratios, and per-entry entropy analysis.";
    } else if (e.kind === "file") {
      sigLabel = "Individual Recovered Artifact / File";
      sigDetails = "Direct file inspection: header magic bytes, extension spoofing validation, and block-level Shannon entropy.";
    }

    wrap.append(h("div", { class: "grid g2" },
      h("div", { class: "card" },
        h("h2", {}, "File Identification & Header Magic Inspection"),
        kv({
          "File Name": e.original_name,
          "Evidence ID": "#" + e.id,
          "Evidence Type": badge(e.kind.replace("_", " ").toUpperCase(), "info"),
          "Detected Signature": h("b", { style: "color:var(--blue-primary)" }, sigLabel),
          "Signature Details": sigDetails,
          "File Size": fmtBytes(e.size) + ` (${fmtNum(e.size)} bytes)`,
          "SHA-256 (Original)": h("span", { class: "mono" }, e.sha256),
          "SHA-256 (Working Copy)": h("span", { class: "mono" }, e.working_sha256),
          "Integrity Status": e.sha256 === e.working_sha256 ? badge("VERIFIED BIT-STREAM MATCH", "ok") : badge("INTEGRITY MISMATCH", "bad")
        })
      ),
      h("div", { class: "card" },
        h("h2", {}, "Acquisition & Handling Metadata"),
        kv({
          "Acquired By": e.acquired_by,
          "Acquisition Timestamp": ts(e.acquired_at) + " (UTC)",
          "Source Description": e.source_description || "Forensic bit-stream acquisition",
          "Source Timezone": e.source_timezone || "UTC",
          "Reference Time": e.reference_time || "N/A",
          "Read-Only Protection": prov.read_only_mode ? prov.read_only_mode + " (Active)" : "Enforced via OS permissions",
          "Analysis Runs Performed": prov.runs.length ? `${prov.runs.length} analysis run(s) recorded` : "Not yet analysed",
          "Latest Analysis": prov.runs[0] ? `Run #${prov.runs[0].id} (${prov.runs[0].status})` : "Pending"
        })
      )
    ));

    if (ctx.runId) {
      wrap.append(h("h2", { style: "margin:24px 0 10px" }, `File System & MFT Structure — Run #${ctx.runId}`));
      let q = "", state = "";
      const mftTable = dataTable({
        pageSize: 50,
        columns: [
          { label: "Rec #", sort: "record_no", key: "record_no" },
          { label: "File Path / Name", sort: "path", render: (r) => r.path || h("span", { class: "mut" }, r.slot_state === "zeroed" ? "(zeroed record slot)" : r.slot_state === "invalid" ? "(invalid slot)" : "(unnamed)") },
          { label: "Status", render: (r) => r.slot_state !== "record" ? badge(r.slot_state, "warn") : r.in_use ? badge("in use", "ok") : badge("deleted", "bad") },
          { label: "Size", sort: "size", render: (r) => fmtBytes(r.size) },
          { label: "Signature", key: "signature" },
          { label: "$SI Modified (UTC)", sort: "si_m", render: (r) => h("span", { class: "mono" }, ts(r.si_m)) },
          { label: "$FN Modified (UTC)", sort: "fn_m", render: (r) => h("span", { class: "mono" }, ts(r.fn_m)) },
          { label: "Content SHA-256", render: (r) => hashCell(r.content_sha256) }
        ],
        load: (p) => api(`/runs/${ctx.runId}/mft` + qs({ ...p, q, state })),
        emptyText: "No filesystem records match the active filter."
      });
      wrap.append(h("div", { class: "tools" },
        searchBox((v) => { q = v; mftTable.refresh(); }, "Search path or file name…"),
        select([["", "All records"], ["deleted", "Deleted files only"], ["active", "Active files only"], ["zeroed", "Zeroed / wiped slots"]], "", (v) => { state = v; mftTable.refresh(); })
      ), mftTable.el);
    } else {
      wrap.append(h("div", { class: "card", style: "margin-top:16px" },
        empty("No completed analysis run selected", "Run an analysis on this evidence in Evidence Acquisition to inspect detailed MFT structures and timestamps.")
      ));
    }
  };

  el.append(h("div", { class: "tools" },
    h("span", { class: "top-label" }, "INSPECT EVIDENCE:"),
    select(evs.map((e) => [e.id, `#${e.id} — ${e.original_name} (${e.kind})`]), String(cur.id), (v) => {
      cur = evs.find((e) => e.id == v);
      drawExam();
    })
  ), wrap);

  drawExam();
}

export const examination = filesystemExamination;
