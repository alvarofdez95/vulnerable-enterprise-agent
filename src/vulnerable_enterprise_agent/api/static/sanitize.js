/** Centralized frontend escaping and safe DOM element builders (U2). */

const FORBIDDEN_ATTR_RE = /^on/i;
const SAFE_TAG_RE = /^[a-z][a-z0-9-]*$/;

export function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function safeText(value) {
  return String(value ?? "");
}

export function createSafeElement(doc, tag, options = {}) {
  if (!SAFE_TAG_RE.test(tag) || tag === "script" || tag === "iframe" || tag === "object") {
    throw new Error(`Disallowed DOM tag requested: ${tag}`);
  }
  const el = doc.createElement(tag);
  if (options.className) {
    el.className = safeText(options.className);
  }
  if (options.text !== undefined && options.text !== null) {
    el.textContent = safeText(options.text);
  }
  if (options.attrs) {
    for (const [key, rawVal] of Object.entries(options.attrs)) {
      if (FORBIDDEN_ATTR_RE.test(key) || key.toLowerCase() === "style" || key.toLowerCase() === "srcdoc") {
        throw new Error(`Disallowed DOM attribute requested: ${key}`);
      }
      const strVal = safeText(rawVal);
      if ((key.toLowerCase() === "href" || key.toLowerCase() === "src") && /^\s*javascript:/i.test(strVal)) {
        throw new Error(`Disallowed URL scheme for attribute ${key}`);
      }
      el.setAttribute(key, strVal);
    }
  }
  return el;
}
