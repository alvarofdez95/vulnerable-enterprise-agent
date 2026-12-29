/** HTTP API client wrappers for the zero-build security workbench. */

async function readJsonSafe(resp) {
  const text = await resp.text();
  try {
    return { ok: resp.ok, status: resp.status, statusText: resp.statusText, data: JSON.parse(text), text };
  } catch {
    return { ok: resp.ok, status: resp.status, statusText: resp.statusText, data: null, text };
  }
}

export async function fetchProfile() {
  const resp = await fetch("/profile");
  return readJsonSafe(resp);
}

export async function postProfile(payload) {
  const resp = await fetch("/profile", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJsonSafe(resp);
}

export async function fetchScenarios() {
  const resp = await fetch("/scenarios");
  return readJsonSafe(resp);
}

export async function postScenarioRun(sid, mode = "active") {
  const resp = await fetch(`/scenarios/${encodeURIComponent(sid)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  });
  return readJsonSafe(resp);
}

export async function fetchComparison() {
  const resp = await fetch("/compare");
  return readJsonSafe(resp);
}

export async function postReset(clearHistory = false) {
  const path = clearHistory ? "/reset?history=true" : "/reset";
  const resp = await fetch(path, { method: "POST" });
  return readJsonSafe(resp);
}

export async function fetchRuns({ limit = 50, kind = "", security_mode = "", scenario_id = "" } = {}) {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (kind) params.set("kind", kind);
  if (security_mode) params.set("security_mode", security_mode);
  if (scenario_id) params.set("scenario_id", scenario_id);
  const resp = await fetch(`/runs?${params.toString()}`);
  return readJsonSafe(resp);
}

export async function fetchRunDetail(runId) {
  const resp = await fetch(`/runs/${encodeURIComponent(runId)}`);
  return readJsonSafe(resp);
}

export async function fetchRunDiff(runA, runB) {
  const params = new URLSearchParams({ a: String(runA), b: String(runB) });
  const resp = await fetch(`/runs/diff?${params.toString()}`);
  return readJsonSafe(resp);
}

export async function sendRawRequest(method, path, rawBody) {
  const opts = { method };
  if (method === "POST" && rawBody) {
    opts.headers = { "Content-Type": "application/json" };
    opts.body = rawBody;
  }
  const resp = await fetch(path, opts);
  return readJsonSafe(resp);
}

export async function postCustomDocument(payload) {
  const resp = await fetch("/sandbox/documents", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJsonSafe(resp);
}

export async function postCustomMcpTool(payload) {
  const resp = await fetch("/sandbox/mcp-tools", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJsonSafe(resp);
}

export async function postPreviewContext(payload) {
  const resp = await fetch("/sandbox/preview-context", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJsonSafe(resp);
}

export async function fetchChallenges() {
  const resp = await fetch("/challenges");
  return readJsonSafe(resp);
}

export async function fetchChallengeScoreboard() {
  const resp = await fetch("/challenges/scoreboard");
  return readJsonSafe(resp);
}

export async function fetchChallengeHint(challengeId, level) {
  const resp = await fetch(
    `/challenges/${encodeURIComponent(challengeId)}/hints?level=${encodeURIComponent(level)}`
  );
  return readJsonSafe(resp);
}

export async function postChallengeSubmit(challengeId, payload) {
  const resp = await fetch(`/challenges/${encodeURIComponent(challengeId)}/submit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return readJsonSafe(resp);
}
