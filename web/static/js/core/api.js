// Thin fetch wrapper: JSON in/out, consistent errors, timeouts.
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function qs(params) {
  params = params || {};
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    u.set(k, String(v));
  }
  const s = u.toString();
  return s ? "?" + s : "";
}

async function request(path, { method = "GET", body, timeout = 120000, formData, signal } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  if (signal) signal.addEventListener("abort", () => ctrl.abort());
  const init = { method, signal: ctrl.signal, headers: {} };
  if (formData) init.body = formData;
  else if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    clearTimeout(timer);
    if (e.name === "AbortError") throw new ApiError("The request timed out or was cancelled.", 0);
    throw new ApiError("Could not reach the DNS Sentinel server. Is it still running?", 0);
  }
  clearTimeout(timer);
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch (e) { data = null; }
  }
  if (!res.ok) {
    throw new ApiError((data && data.error) || `Request failed (HTTP ${res.status})`, res.status);
  }
  return { data, headers: res.headers };
}

export const api = {
  get: async (path, params, opts) => (await request(path + qs(params), opts)).data,
  post: async (path, body, opts) => (await request(path, { method: "POST", body: body ?? {}, ...opts })).data,
  patch: async (path, body) => (await request(path, { method: "PATCH", body })).data,
  put: async (path, body) => (await request(path, { method: "PUT", body })).data,
  del: async (path) => (await request(path, { method: "DELETE" })).data,
  // Legacy list endpoints return a bare array with the total in X-Total-Count.
  list: async (path, params) => {
    const { data, headers } = await request(path + qs(params));
    return { items: data || [], total: Number(headers.get("X-Total-Count")) || (data || []).length };
  },
  url: (path, params) => path + qs(params),
};
