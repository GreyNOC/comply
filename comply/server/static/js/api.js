// Thin API client and shared session state for the Comply console.

export const state = {
  user: null,
  csrf: null,
  workspace: { name: "Comply", lockdown: false, lockdown_reason: "", lockdown_at: "" },
  permissions: { role: "", manage: false, approve: false },
  demoMode: false,
  demoAccounts: [],
  meta: null,
  pendingCount: 0,
  oneTimeKey: null,
};

export class ApiError extends Error {
  constructor(message, code = "request_failed", status = 0, payload = null) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.payload = payload;
  }
}

export async function api(path, { method = "GET", body, headers = {} } = {}) {
  const opts = {
    method,
    credentials: "same-origin",
    headers: { Accept: "application/json", ...headers },
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const mutating = !["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase());
  if (mutating && state.csrf) {
    opts.headers["X-CSRF-Token"] = state.csrf;
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (err) {
    throw new ApiError("Unable to reach the Comply control plane. Is the server running?", "network_error", 0);
  }
  const contentType = res.headers.get("content-type") || "";
  let payload = null;
  if (contentType.includes("application/json")) {
    try {
      payload = await res.json();
    } catch {
      payload = null;
    }
  } else {
    try {
      const text = await res.text();
      if (text) payload = { error: text };
    } catch {
      payload = null;
    }
  }
  if (!res.ok) {
    const message = (payload && payload.error) || `Request failed with status ${res.status}`;
    const code = (payload && payload.code) || "request_failed";
    const error = new ApiError(message, code, res.status, payload);
    if (res.status === 401 && !path.startsWith("/api/auth/")) {
      state.user = null;
      state.permissions = { role: "", manage: false, approve: false };
      window.dispatchEvent(new CustomEvent("comply:unauthorized"));
    }
    throw error;
  }
  return payload;
}

export async function loadSession() {
  const data = await api("/api/auth/session");
  state.csrf = data.csrf_token;
  state.workspace = data.workspace || { name: "Comply" };
  state.demoMode = !!data.demo_mode;
  state.demoAccounts = data.demo_accounts || [];
  state.user = data.user || null;
  state.permissions = data.permissions || { role: "", manage: false, approve: false };
  if (!state.user) {
    state.meta = null;
    state.pendingCount = 0;
  }
  return data;
}

export async function login(email, password) {
  const data = await api("/api/auth/login", { method: "POST", body: { email, password } });
  state.csrf = data.csrf_token;
  state.user = data.user;
  state.permissions = data.permissions || { role: "", manage: false, approve: false };
  state.workspace = data.workspace || state.workspace;
  return data;
}

export async function logout() {
  try {
    await api("/api/auth/logout", { method: "POST", body: {} });
  } finally {
    state.user = null;
    state.meta = null;
    state.pendingCount = 0;
    state.oneTimeKey = null;
    state.permissions = { role: "", manage: false, approve: false };
    await loadSession().catch(() => {});
  }
}

export async function loadMeta(force = false) {
  if (!state.meta || force) {
    state.meta = await api("/api/meta");
  }
  return state.meta;
}

export function applyWorkspace(workspace) {
  if (!workspace) return;
  state.workspace = { ...state.workspace, ...workspace };
  window.dispatchEvent(new CustomEvent("comply:workspace-updated"));
}

export async function refreshCounts({ refreshMeta = false } = {}) {
  try {
    const data = await api("/api/approvals?status=pending");
    state.pendingCount = (data.approvals || []).length;
  } catch {
    // Badge refresh is best-effort; the page itself reports real errors.
  }
  if (state.user) {
    try {
      const session = await api("/api/auth/session");
      if (session?.workspace) state.workspace = { ...state.workspace, ...session.workspace };
    } catch {
      // Workspace refresh is best-effort; mutations still enforce state server-side.
    }
  }
  if (refreshMeta) {
    try {
      await loadMeta(true);
    } catch {
      // Best-effort.
    }
  }
  window.dispatchEvent(new CustomEvent("comply:counts-updated"));
}

export const canManage = () => !!state.permissions?.manage;
export const canApprove = () => !!state.permissions?.approve;

export function roleLabel(role) {
  return { admin: "Administrator", approver: "Approver", viewer: "Viewer" }[role] || role || "Member";
}
