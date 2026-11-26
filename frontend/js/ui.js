// DOM helpers, components and dependency-free SVG charts.
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "html") el.innerHTML = v;      // only used with strings built from escaped values
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) { if (c === null || c === undefined || c === false) continue; el.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return el;
}
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export function toast(msg, kind = "") { const t = h("div", { class: "toast " + kind }, msg); document.getElementById("toasts").append(t); setTimeout(() => t.remove(), kind === "err" ? 7000 : 3500); }
export const fmtBytes = (n) => { if (n == null) return ""; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; n = Number(n); while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
export const fmtNum = (n) => (n == null ? "–" : Number(n).toLocaleString());
export const pct = (x, d = 1) => (x == null ? "N/A" : (x * 100).toFixed(d) + "%");
export const shortHash = (s) => (s ? s.slice(0, 10) + "…" + s.slice(-6) : "");
export const ts = (s) => (s ? s.replace("T", " ").replace(/\.\d+Z?$/, "").replace("Z", "") : "");
export const badge = (text, kind) => h("span", { class: "badge b-" + (kind || "mut") }, text);
export const sevBadge = (s) => badge(s, { high: "bad", medium: "warn", low: "info", info: "mut" }[s] || "mut");
export const statusBadge = (s) => badge(s, { completed: "ok", valid: "ok", confirmed: "ok", running: "info", queued: "info", pending: "mut", needs_review: "warn", failed: "bad", damaged: "bad", truncated: "warn", wiped: "bad", dismissed: "mut", unvalidated: "mut", open: "info", closed: "mut" }[s] || "mut");
export function copy(text) { navigator.clipboard?.writeText(text).then(() => toast("Copied")); }
export const hashCell = (s) => (s ? h("span", { class: "mono", title: s + " (click to copy)", style: "cursor:pointer", onclick: () => copy(s) }, shortHash(s)) : "");

export function empty(title, text) { return h("div", { class: "empty" }, h("b", {}, title), text || ""); }

// Server-driven table: columns [{key,label,render,sort}], load(params)->{items,total}
export function dataTable({ columns, load, pageSize = 50, toolbar, emptyText = "No records" }) {
  const state = { offset: 0, sort: null, dir: "asc", q: "" };
  const body = h("tbody"), head = h("tr"), info = h("span"), prev = h("button", { class: "btn sm" }, "‹ Prev"), next = h("button", { class: "btn sm" }, "Next ›");
  const wrap = h("div", { class: "card tight" }, h("div", { class: "tw" }, h("table", {}, h("thead", {}, head), body)), h("div", { class: "pager" }, prev, next, info));
  columns.forEach((c) => head.append(h("th", { class: c.sort ? "s" : "", onclick: c.sort ? () => { state.dir = state.sort === c.sort && state.dir === "asc" ? "desc" : "asc"; state.sort = c.sort; state.offset = 0; refresh(); } : null }, c.label)));
  async function refresh() {
    body.innerHTML = ""; body.append(h("tr", {}, h("td", { colspan: columns.length, class: "mut" }, "Loading…")));
    try {
      const r = await load({ limit: pageSize, offset: state.offset, sort: state.sort, dir: state.dir, q: state.q });
      body.innerHTML = "";
      if (!r.items.length) body.append(h("tr", {}, h("td", { colspan: columns.length }, empty(emptyText))));
      r.items.forEach((row) => body.append(h("tr", {}, columns.map((c) => h("td", { class: c.cls || "" }, c.render ? c.render(row) : row[c.key] ?? "")))));
      info.textContent = r.total ? `${state.offset + 1}–${Math.min(state.offset + pageSize, r.total)} of ${fmtNum(r.total)}` : "0 results";
      prev.disabled = state.offset === 0; next.disabled = state.offset + pageSize >= r.total;
    } catch (e) { body.innerHTML = ""; body.append(h("tr", {}, h("td", { colspan: columns.length, style: "color:var(--bad)" }, e.message))); }
  }
  prev.onclick = () => { state.offset = Math.max(0, state.offset - pageSize); refresh(); };
  next.onclick = () => { state.offset += pageSize; refresh(); };
  const api_ = { el: wrap, state, refresh: () => { state.offset = 0; return refresh(); }, reload: refresh };
  refresh();
  return api_;
}
export function searchBox(onChange, placeholder = "Search…") {
  let t; return h("input", { type: "search", placeholder, style: "min-width:220px", oninput: (e) => { clearTimeout(t); t = setTimeout(() => onChange(e.target.value), 300); } });
}
export function select(options, value, onChange, all) {
  const s = h("select", { onchange: (e) => onChange(e.target.value) }, all ? h("option", { value: "" }, all) : null, options.map((o) => { const [v, l] = Array.isArray(o) ? o : [o, o]; return h("option", { value: v, selected: v === value }, l); }));
  return s;
}
export function modal(title, content, actions) {
  const m = h("div", { class: "modal", onclick: (e) => e.target === m && m.remove() }, h("div", { class: "card" }, h("div", { class: "row", style: "justify-content:space-between;align-items:center;margin-bottom:10px" }, h("h2", { style: "margin:0" }, title), h("button", { class: "btn sm", onclick: () => m.remove() }, "Close")), content, actions ? h("div", { class: "row", style: "margin-top:14px" }, actions) : null));
  document.body.append(m); return m;
}
export function kv(obj) { return h("dl", { class: "kv" }, Object.entries(obj).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "")])); }
export function kpi(label, value, detail, color, icon) {
  const iconEl = icon ? h("div", { class: "kpi-ico", html: icon }) : null;
  return h("div", { class: "card kpi cyber-kpi" },
    h("div", { class: "row", style: "justify-content:space-between;align-items:flex-start;margin:0 0 6px" },
      h("div", { class: "l" }, label),
      iconEl
    ),
    h("div", { class: "v", style: color ? "color:" + color : "" }, value),
    detail ? h("div", { class: "d" }, detail) : null
  );
}

// ---------------- charts (SVG strings) ----------------
const PAL = ["#2166CC", "#19A77A", "#397EDB", "#0EA5E9", "#6366F1", "#F59E0B", "#10B981", "#8B5CF6", "#64748B", "#94A3B8"];
export const color = (i) => PAL[i % PAL.length];
function svgWrap(w, hgt, inner) { const d = h("div"); d.innerHTML = `<svg viewBox="0 0 ${w} ${hgt}" width="100%" role="img">${inner}</svg>`; return d; }
export function barChart(data, { w = 520, hgt = 220, fmt = (v) => v, colors } = {}) {
  if (!data.length) return empty("No data");
  const m = { l: 62, r: 10, t: 10, b: 58 }, iw = w - m.l - m.r, ih = hgt - m.t - m.b, max = Math.max(...data.map((d) => d.value), 1), bw = iw / data.length;
  let s = "";
  for (let i = 0; i <= 4; i++) { const y = m.t + ih - (ih * i) / 4; s += `<line x1="${m.l}" x2="${w - m.r}" y1="${y}" y2="${y}" stroke="#DCE5EF" stroke-dasharray="3 3"/><text x="${m.l - 6}" y="${y + 4}" text-anchor="end" fill="#5F738E">${esc(fmt(Math.round((max * i) / 4 * 100) / 100))}</text>`; }
  data.forEach((d, i) => { const bh = (ih * d.value) / max, x = m.l + i * bw + bw * 0.15, y = m.t + ih - bh; s += `<rect x="${x}" y="${y}" width="${bw * 0.7}" height="${Math.max(bh, 0)}" rx="4" fill="${(colors && colors[i]) || d.color || color(i)}"><title>${esc(d.label)}: ${esc(fmt(d.value))}</title></rect><text x="${x + bw * 0.35}" y="${hgt - m.b + 14}" text-anchor="end" transform="rotate(-30 ${x + bw * 0.35} ${hgt - m.b + 14})" fill="#5F738E">${esc(String(d.label).slice(0, 16))}</text>`; });
  return svgWrap(w, hgt, s);
}
export function groupedBars(groups, series, { w = 620, hgt = 260, max = 1, fmt = (v) => (v * 100).toFixed(0) + "%" } = {}) {
  const m = { l: 44, r: 10, t: 10, b: 66 }, iw = w - m.l - m.r, ih = hgt - m.t - m.b, gw = iw / groups.length, bw = (gw * 0.8) / series.length;
  let s = "";
  for (let i = 0; i <= 4; i++) { const y = m.t + ih - (ih * i) / 4; s += `<line x1="${m.l}" x2="${w - m.r}" y1="${y}" y2="${y}" stroke="#DCE5EF" stroke-dasharray="3 3"/><text x="${m.l - 6}" y="${y + 4}" text-anchor="end" fill="#5F738E">${esc(fmt((max * i) / 4))}</text>`; }
  groups.forEach((g, gi) => { series.forEach((sr, si) => { const v = sr.values[gi]; const x = m.l + gi * gw + gw * 0.1 + si * bw; if (v == null) { s += `<text x="${x + bw / 2}" y="${m.t + ih - 4}" text-anchor="middle" style="font-size:9px" fill="#5F738E">N/A</text>`; return; } const bh = (ih * Math.min(v, max)) / max; s += `<rect x="${x}" y="${m.t + ih - bh}" width="${bw - 2}" height="${bh}" rx="3" fill="${sr.color}"><title>${esc(sr.name)} — ${esc(g)}: ${esc(fmt(v))}</title></rect>`; }); s += `<text x="${m.l + gi * gw + gw / 2}" y="${hgt - m.b + 14}" text-anchor="end" transform="rotate(-25 ${m.l + gi * gw + gw / 2} ${hgt - m.b + 14})" fill="#5F738E">${esc(g)}</text>`; });
  const d = svgWrap(w, hgt, s); d.append(h("div", { class: "legend" }, series.map((sr) => h("span", {}, h("i", { style: "background:" + sr.color }), sr.name)))); return d;
}
export function donut(data, { size = 190 } = {}) {
  const tot = data.reduce((a, d) => a + d.value, 0); if (!tot) return empty("No data");
  const r = 70, c = 2 * Math.PI * r; let off = 0, s = `<circle cx="100" cy="100" r="${r}" fill="none" stroke="#EAF2FD" stroke-width="24"/>`;
  data.forEach((d, i) => { const len = (d.value / tot) * c; s += `<circle cx="100" cy="100" r="${r}" fill="none" stroke="${d.color || color(i)}" stroke-width="24" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 100 100)"><title>${esc(d.label)}: ${d.value}</title></circle>`; off += len; });
  s += `<text x="100" y="105" text-anchor="middle" style="font-size:20px;fill:#17263D;font-weight:800">${tot.toLocaleString()}</text>`;
  const el = h("div", { class: "row", style: "align-items:center;flex-wrap:nowrap" }, svgWrap(200, 200, s), h("div", { class: "legend", style: "flex-direction:column;gap:6px" }, data.map((d, i) => h("span", {}, h("i", { style: "background:" + (d.color || color(i)) }), `${d.label} — ${d.value.toLocaleString()}`))));
  el.firstChild.style.width = size + "px"; return el;
}
export function stackedTimeline(rows, cats, { w = 900, hgt = 200 } = {}) {   // rows: [{x:'2025-09-01 10', cat, n}]
  const xs = [...new Set(rows.map((r) => r.x))].sort(); if (!xs.length) return empty("No events");
  const by = {}; rows.forEach((r) => { (by[r.x] ||= {})[r.cat] = r.n; });
  const m = { l: 40, r: 10, t: 8, b: 30 }, iw = w - m.l - m.r, ih = hgt - m.t - m.b, bw = iw / xs.length, max = Math.max(...xs.map((x) => Object.values(by[x]).reduce((a, b) => a + b, 0)), 1);
  let s = `<line x1="${m.l}" x2="${w - m.r}" y1="${m.t + ih}" y2="${m.t + ih}" stroke="#DCE5EF"/><text x="${m.l - 6}" y="${m.t + 8}" text-anchor="end" fill="#5F738E">${max}</text>`;
  xs.forEach((x, i) => { let y = m.t + ih; cats.forEach((c, ci) => { const n = by[x][c.key] || 0; const bh = (ih * n) / max; y -= bh; if (n) s += `<rect x="${m.l + i * bw}" y="${y}" width="${Math.max(bw - 1, 1)}" height="${bh}" rx="2" fill="${c.color}"><title>${esc(x)} ${esc(c.key)}: ${n}</title></rect>`; }); });
  const step = Math.ceil(xs.length / 8); xs.forEach((x, i) => { if (i % step === 0) s += `<text x="${m.l + i * bw}" y="${hgt - 10}" fill="#5F738E">${esc(x.slice(5))}</text>`; });
  const d = svgWrap(w, hgt, s); d.append(h("div", { class: "legend" }, cats.map((c) => h("span", {}, h("i", { style: "background:" + c.color }), c.key)))); return d;
}
export function gauge(value, label) {
  const v = Math.max(0, Math.min(100, value || 0)), col = v > 66 ? "var(--bad)" : v > 33 ? "var(--warn)" : "var(--ok)";
  return h("div", {}, h("div", { class: "row", style: "justify-content:space-between" }, h("span", {}, label), h("b", { style: "color:" + col }, v.toFixed(1) + " / 100")), h("div", { class: "bar", style: "margin-top:6px" }, h("i", { style: `width:${v}%;background:${col}` })));
}
