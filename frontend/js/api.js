// Thin client for the backend REST API. Every call hits the server; nothing is cached or mocked.
let token = localStorage.getItem("fx_token") || null;
export const session = { user: JSON.parse(localStorage.getItem("fx_user") || "null") };
export function setSession(t, u) {
  token = t; session.user = u;
  if (t) { localStorage.setItem("fx_token", t); localStorage.setItem("fx_user", JSON.stringify(u)); }
  else { localStorage.removeItem("fx_token"); localStorage.removeItem("fx_user"); }
}
export const hasToken = () => !!token;
export class ApiError extends Error { constructor(m, status) { super(m); this.status = status; } }

export async function api(path, { method = "GET", body, form } = {}) {
  const opt = { method, headers: {} };
  if (token) opt.headers.Authorization = "Bearer " + token;
  if (form) opt.body = form;
  else if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  let r;
  try { r = await fetch("/api" + path, opt); } catch (e) { throw new ApiError("Cannot reach the backend server (is it running?)", 0); }
  let data = null;
  try { data = await r.json(); } catch { /* non-JSON */ }
  if (r.status === 401 && token) { setSession(null, null); location.hash = "#/login"; throw new ApiError("Session expired — please sign in again", 401); }
  if (!r.ok) throw new ApiError((data && data.error) || r.statusText, r.status);
  return data;
}
export const qs = (o) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(o || {})) if (v !== undefined && v !== null && v !== "") p.set(k, v); const s = p.toString(); return s ? "?" + s : ""; };
export const downloadUrl = (path) => "/api" + path + (path.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(token);
