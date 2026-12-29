/** Shell-safe curl command builders and clipboard copy helpers (U3). */

export function shellEscapeSingleQuotes(value) {
  return String(value ?? "").replaceAll("'", "'\\''");
}

export function buildCurlCommand({ baseUrl, method, path, body = null, token = null }) {
  const origin = String(baseUrl || "http://127.0.0.1:8001").replace(/\/+$/, "");
  const cleanPath = String(path || "/").startsWith("/") ? String(path) : `/${path}`;
  const upperMethod = String(method || "GET").toUpperCase();
  const url = `${origin}${cleanPath}`;

  const parts = ["curl", "-sS", "-X", upperMethod, `'${shellEscapeSingleQuotes(url)}'`];
  if (token) {
    parts.push("-H", `'Authorization: Bearer ${shellEscapeSingleQuotes(token)}'`);
  }
  if (upperMethod !== "GET" && body !== null && body !== undefined && body !== "") {
    const serialized = typeof body === "string" ? body : JSON.stringify(body);
    parts.push("-H", "'Content-Type: application/json'");
    parts.push("-d", `'${shellEscapeSingleQuotes(serialized)}'`);
  }
  return parts.join(" ");
}

export function buildScenarioCurl(baseUrl, scenarioId, mode = "active") {
  return buildCurlCommand({
    baseUrl,
    method: "POST",
    path: `/scenarios/${encodeURIComponent(scenarioId)}/run`,
    body: { mode },
  });
}

export function buildPlaygroundCurl(baseUrl, method, path, rawBody) {
  return buildCurlCommand({
    baseUrl,
    method,
    path,
    body: method === "POST" ? rawBody : null,
  });
}

export async function copyTextToClipboard(nav, text) {
  if (nav && nav.clipboard && typeof nav.clipboard.writeText === "function") {
    await nav.clipboard.writeText(text);
    return true;
  }
  return false;
}
