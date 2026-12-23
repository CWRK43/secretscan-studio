const fs = require("fs");
const assert = require("assert");
const js = fs.readFileSync("ui/app.js", "utf8");
const html = fs.readFileSync("ui/index.html", "utf8");
// extract I18N keys per language crudely
function keys(lang) {
  const start = js.indexOf(lang + ": {");
  const end = js.indexOf("\n  },", start);
  const block = js.slice(start, end);
  return [...new Set([...block.matchAll(/(?:^|[,{]\s*)(\w+):/gm)].map(m => m[1]))].filter(k => k !== "en" && k !== "fa").sort();
}
assert.deepStrictEqual(keys("en"), keys("fa"), "i18n key mismatch");
// every data-i18n in html exists in en
for (const m of html.matchAll(/data-i18n="(\w+)"/g)) {
  assert(keys("en").includes(m[1]), "missing i18n " + m[1]);
}
// no external requests, no innerHTML with finding data (textContent used)
assert(!/https?:\/\//.test(js), "external URL in app.js");
assert(!js.includes("innerHTML = f."), "finding injected via innerHTML");
assert(js.includes("textContent = f.masked"));
assert(js.includes("dialog.confirm(t().confirmClean)"));
const conf = JSON.parse(fs.readFileSync("src-tauri/tauri.conf.json", "utf8"));
assert(conf.app.security.csp.includes("default-src 'self'"));
const cap = JSON.parse(fs.readFileSync("src-tauri/capabilities/default.json", "utf8"));
assert(cap.permissions.every(p => !p.includes("fs:") && !p.includes("shell")), "overbroad capability");
console.log("ui tests passed");
