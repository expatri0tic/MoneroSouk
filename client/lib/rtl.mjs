// Language direction helper for Arabic and Urdu.
export const RTL_LANGS = Object.freeze(["ar", "ur", "fa"]);

export function dirForLang(lang) {
  return RTL_LANGS.includes(String(lang || "").toLowerCase()) ? "rtl" : "ltr";
}

export function applyDocumentDirection(doc, lang) {
  const code = String(lang || "en").toLowerCase();
  const dir = dirForLang(code);
  if (doc && doc.documentElement) {
    doc.documentElement.dir = dir;
    doc.documentElement.lang = code;
  }
  return dir;
}
