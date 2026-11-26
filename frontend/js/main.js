import { api, session, setSession, hasToken } from "./api.js";
import { h, toast, badge, statusBadge, empty } from "./ui.js";
import * as core from "./pages_core.js";
import * as analysis from "./pages_analysis.js";
import * as trust from "./pages_trust.js";

const ico = (d) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;

export const BITLOOM_LOGO = `
<svg viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="shieldGrad" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
      <stop stop-color="#1E5BB8"/>
      <stop offset="1" stop-color="#142943"/>
    </linearGradient>
  </defs>
  <path d="M18 2L32 7.5V17C32 25.5 26 31 18 34C10 31 4 25.5 4 17V7.5L18 2Z" fill="url(#shieldGrad)" stroke="#397EDB" stroke-width="1.6"/>
  <circle cx="18" cy="14" r="2.5" fill="#19A77A"/>
  <path d="M13 14C13 16.8 15.2 19 18 19C20.8 19 23 16.8 23 14" stroke="#EAF2FD" stroke-width="1.3" stroke-linecap="round"/>
  <path d="M10.5 14C10.5 18.2 13.8 21.5 18 21.5C22.2 21.5 25.5 18.2 25.5 14" stroke="#EAF2FD" stroke-width="1.2" stroke-linecap="round" stroke-dasharray="2 2"/>
  <line x1="15" y1="24.5" x2="21" y2="24.5" stroke="#397EDB" stroke-width="1.5" stroke-linecap="round"/>
  <line x1="13" y1="27.5" x2="23" y2="27.5" stroke="#EAF2FD" stroke-width="1.3" stroke-linecap="round"/>
</svg>`;

export const I = {
  dash: ico('<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>'),
  case: ico('<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><path d="M8 2v4M16 2v4M2 10h20"/>'),
  ev: ico('<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>'),
  exam: ico('<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><path d="M11 8v6M8 11h6"/>'),
  carve: ico('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><path d="M9 15l2 2 4-4"/>'),
  ml: ico('<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>'),
  tl: ico('<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>'),
  af: ico('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'),
  rw: ico('<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>'),
  rep: ico('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>'),
  prov: ico('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>'),
};

export const ctx = { caseId: +localStorage.getItem("fx_case") || null, runId: null, cases: [], runs: [] };

const routes = [
  ["overview", "Overview", I.dash, core.dashboard],
  ["acquisition", "Evidence Acquisition", I.ev, core.evidenceAcquisition],
  ["examination", "Filesystem Examination", I.exam, core.filesystemExamination],
  ["recovery", "File Recovery", I.carve, analysis.fileRecovery],
  ["classification", "ML Classification", I.ml, analysis.mlClassification],
  ["timeline", "Forensic Timeline", I.tl, analysis.forensicTimeline],
  ["antiforensics", "Anti-Forensic Analysis", I.af, analysis.antiForensicAnalysis],
  ["ransomware", "Ransomware Correlation", I.rw, analysis.ransomwareCorrelation],
  ["reports", "Investigation Reports", I.rep, trust.investigationReports],
];

const aliases = {
  dashboard: "overview",
  overview: "overview",
  cases: "acquisition",
  evidence: "acquisition",
  acquisition: "acquisition",
  integrity: "acquisition",
  custody: "acquisition",
  provenance: "acquisition",
  hashchain: "acquisition",
  examination: "examination",
  extraction: "examination",
  artifacts: "examination",
  carve: "recovery",
  carving: "recovery",
  recovery: "recovery",
  fragments: "classification",
  ml: "classification",
  classification: "classification",
  timeline: "timeline",
  analysis: "antiforensics",
  antiforensics: "antiforensics",
  indicators: "antiforensics",
  ransomware: "ransomware",
  correlation: "ransomware",
  reports: "reports",
  settings: "overview",
};

const byKey = Object.fromEntries(routes.map((r) => [r[0], r]));

async function loadCtx() {
  ctx.cases = (await api("/cases")).items;
  if (!ctx.cases.find((c) => c.id === ctx.caseId)) ctx.caseId = ctx.cases[0]?.id || null;
  localStorage.setItem("fx_case", ctx.caseId || "");
  ctx.runs = ctx.caseId ? (await api(`/cases/${ctx.caseId}/runs`)).items : [];
  const done = ctx.runs.filter((r) => r.status === "completed");
  if (!ctx.runs.find((r) => r.id === ctx.runId && r.status === "completed")) ctx.runId = done[0]?.id || null;
}

export const refreshCtx = async () => { await loadCtx(); render(); };

export function needRun(el, what = "this view") {
  if (!ctx.caseId) {
    el.append(h("div", { class: "card cyber-card" }, empty("No investigation case selected", h("span", {}, "Create or select an investigation case on the ", h("a", { href: "#/acquisition" }, "Evidence Acquisition"), " page first."))));
    return false;
  }
  if (!ctx.runId) {
    el.append(h("div", { class: "card cyber-card" }, empty("No completed analysis for this case", h("span", {}, `Upload evidence and run forensic analysis on the `, h("a", { href: "#/acquisition" }, "Evidence Acquisition"), ` page to populate ${what}.`))));
    return false;
  }
  return true;
}

function loginView() {
  let mode = "login";
  const box = h("div", { class: "card cyber-card" });
  const draw = () => {
    box.innerHTML = "";
    const u = h("input", { placeholder: "analyst", autocomplete: "username" });
    const p = h("input", { type: "password", autocomplete: mode === "login" ? "current-password" : "new-password" });
    const em = h("input", { type: "email", placeholder: "optional email" });

    const go = async () => {
      try {
        const r = await api(mode === "login" ? "/auth/login" : "/auth/register", { method: "POST", body: { username: u.value, password: p.value, email: em.value } });
        setSession(r.token, r.user); location.hash = "#/overview"; boot();
      } catch (e) { toast(e.message, "err"); }
    };

    box.append(
      h("div", { class: "brand", style: "padding:0 0 16px;justify-content:center;text-align:center" },
        h("div", { html: BITLOOM_LOGO, style: "width:48px;height:48px;margin-bottom:8px" }),
        h("div", { class: "brand-title", style: "font-size:20px;letter-spacing:0.04em" }, "BITLOOM"),
        h("div", { class: "brand-sub", style: "font-size:11px" }, "CYBER INTELLIGENCE FORENSICS")
      ),
      h("div", { class: "tabs" },
        h("a", { class: mode === "login" ? "on" : "", onclick: () => { mode = "login"; draw(); } }, "Sign in"),
        h("a", { class: mode === "register" ? "on" : "", onclick: () => { mode = "register"; draw(); } }, "Register")
      ),
      h("label", { class: "f" }, h("span", {}, "Investigator Username"), u),
      mode === "register" ? h("label", { class: "f" }, h("span", {}, "Email (Optional)"), em) : null,
      h("label", { class: "f" }, h("span", {}, "Password" + (mode === "register" ? " (min. 8 characters)" : "")), p),
      h("button", { class: "btn p cyber-btn", style: "width:100%;margin-top:8px", onclick: go }, mode === "login" ? "Authenticate & Enter" : "Create Investigator Account"),
      mode === "register" ? h("p", { class: "mut", style: "font-size:11.5px;text-align:center;margin-top:10px" }, "Initial registered account assumes Administrator privileges.") : null
    );
    [u, p].forEach((i) => i.addEventListener("keydown", (e) => e.key === "Enter" && go()));
  };
  draw();
  return h("div", { class: "login" }, box);
}

let navEl, pageEl, topEl;

async function render() {
  let key = (location.hash.replace(/^#\//, "") || "overview").split("?")[0];
  if (aliases[key]) key = aliases[key];
  const r = byKey[key] || byKey.overview || routes[0];
  navEl.querySelectorAll("a").forEach((a) => a.classList.toggle("on", a.dataset.k === r[0]));
  topEl.replaceChildren(...topbar());
  pageEl.innerHTML = "";
  try {
    await r[3](pageEl, ctx);
  } catch (e) {
    pageEl.append(h("div", { class: "card cyber-card" }, h("b", { style: "color:var(--bad)" }, "Investigation Engine Exception: "), e.message));
  }
}

function topbar() {
  const cs = h("select", {
    class: "cyber-select",
    onchange: async (e) => {
      ctx.caseId = +e.target.value;
      localStorage.setItem("fx_case", ctx.caseId);
      await loadCtx();
      render();
    }
  }, ctx.cases.length ? ctx.cases.map((c) => h("option", { value: c.id, selected: c.id === ctx.caseId }, `${c.case_number} — ${c.title}`.slice(0, 50))) : h("option", {}, "No Active Cases"));

  const done = ctx.runs.filter((r) => r.status === "completed");
  const rs = h("select", {
    class: "cyber-select",
    onchange: (e) => { ctx.runId = +e.target.value; render(); }
  }, done.length ? done.map((r) => h("option", { value: r.id, selected: r.id === ctx.runId }, `Run #${r.id} · ${r.original_name}`.slice(0, 45))) : h("option", {}, "No Completed Analyses"));

  const nowUTC = new Date().toISOString().slice(11, 19) + " UTC";
  const clockEl = h("div", { class: "utc-clock mono" },
    h("span", { class: "radar-dot" }),
    h("span", { id: "top-utc-time" }, nowUTC)
  );

  return [
    h("button", { class: "btn menu", onclick: () => document.querySelector(".side").classList.toggle("closed") }, "☰"),
    h("span", { class: "top-label" }, "CASE:"), cs,
    h("span", { class: "top-label", style: "margin-left:6px" }, "ANALYSIS:"), rs,
    h("span", { class: "sp" }),
    clockEl,
    badge(session.user.role.toUpperCase(), "info"),
    h("span", { style: "font-weight:600;font-size:13px;color:var(--text-primary)" }, session.user.username),
    h("button", { class: "btn sm", onclick: async () => { try { await api("/auth/logout", { method: "POST" }); } catch {} setSession(null, null); boot(); } }, "Sign out")
  ];
}

setInterval(() => {
  const el = document.getElementById("top-utc-time");
  if (el) el.textContent = new Date().toISOString().slice(11, 19) + " UTC";
}, 1000);

async function boot() {
  const app = document.getElementById("app"); app.innerHTML = "";
  if (!hasToken()) { app.append(loginView()); return; }
  try { await loadCtx(); } catch (e) { setSession(null, null); app.append(loginView()); return; }

  navEl = h("nav", { class: "nav" }, routes.map((r) => (
    h("a", { href: "#/" + r[0], "data-k": r[0] },
      h("span", { html: r[2], style: "display:flex;margin-top:1px" }),
      h("span", { class: "nav-txt" }, r[1])
    )
  )));

  const brandEl = h("a", { class: "brand", href: "#/overview", style: "text-decoration:none" },
    h("div", { class: "brand-logo", html: BITLOOM_LOGO }),
    h("div", {},
      h("div", { class: "brand-title" }, "BITLOOM"),
      h("div", { class: "brand-sub" }, "CYBER INTELLIGENCE")
    )
  );

  const statusPill = h("div", { class: "cyber-radar-pill" },
    h("span", { class: "radar-dot" }),
    h("span", {}, "FORENSIC ENGINE ONLINE")
  );

  const userInitial = (session.user.username || "EX").slice(0, 2).toUpperCase();
  const sideUser = h("div", { class: "side-user" },
    h("div", { class: "user-chip" },
      h("div", { class: "user-avatar" }, userInitial),
      h("div", { class: "user-meta" },
        h("b", {}, session.user.username),
        h("div", { class: "user-role" }, session.user.role.toUpperCase() + " EXAMINER")
      )
    )
  );

  topEl = h("div", { class: "top" });
  pageEl = h("div", { class: "page" });

  app.append(
    h("div", { class: "shell" },
      h("aside", { class: "side" },
        brandEl,
        statusPill,
        navEl,
        sideUser
      ),
      h("div", { class: "main" }, topEl, pageEl)
    )
  );
  render();
}

window.addEventListener("hashchange", () => { if (pageEl && hasToken()) render(); });
boot();
