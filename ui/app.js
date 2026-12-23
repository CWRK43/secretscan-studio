"use strict";
const I18N = {
  en: {
    tagline: "Find leaked keys and tokens on your own computer — privately.",
    dropTitle: "Drop files or a folder here",
    dropHint: "Nothing leaves this computer. Secrets are always shown masked.",
    pickFolder: "Choose a folder", pickFiles: "Choose files",
    summary: "Results", searchPh: "Search file or rule…",
    allSeverities: "All severities", exportJson: "Export JSON",
    printReport: "Print report", clean: "Clean findings (with backup)",
    colSeverity: "Severity", colRule: "Type", colFile: "File",
    colLine: "Line", colMasked: "Masked preview",
    noFindings: "No secrets found. A clean scan is good news, not proof nothing ever leaked.",
    guideTitle: "How to use it (1 minute)",
    guide: [
      "Choose the folder you want to check — for example a project or Downloads.",
      "Wait for the scan. Large and binary files are skipped safely.",
      "Read the list: red means act first. The real secret is never shown.",
      "If a finding is real, rotate that key at its provider first — cleaning the file is not enough.",
      "Then press Clean: secrets are replaced and a .bak backup is kept next to each file.",
    ],
    privacy: "Local only: no account, no telemetry, no network requests. Symlinks are never followed.",
    scanning: "Scanning", filesScanned: "files scanned", filesSkipped: "skipped",
    findings: "findings", truncated: "Result list was truncated for safety.",
    confirmClean: "Replace every found secret in these files? A backup containing the ORIGINAL secrets will be kept next to each changed file — delete or secure it after. Rotate real keys first.",
    cleaned: "Cleaned secrets:", cleanFailed: "Clean failed: ",
    scanFailed: "Scan failed: ", chosen: "Selected:",
    severity: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
  },
  fa: {
    tagline: "کلید و توکن لو رفته را روی کامپیوتر خودتان پیدا کنید — خصوصی و محلی.",
    dropTitle: "فایل یا پوشه را اینجا رها کنید",
    dropHint: "هیچ چیزی از این کامپیوتر بیرون نمی‌رود. رازها همیشه ماسک‌شده نشان داده می‌شوند.",
    pickFolder: "انتخاب پوشه", pickFiles: "انتخاب فایل‌ها",
    summary: "نتیجه‌ها", searchPh: "جستجوی فایل یا نوع…",
    allSeverities: "همه‌ی شدت‌ها", exportJson: "خروجی JSON",
    printReport: "چاپ گزارش", clean: "پاک‌سازی یافته‌ها (با پشتیبان)",
    colSeverity: "شدت", colRule: "نوع", colFile: "فایل",
    colLine: "خط", colMasked: "پیش‌نمایش ماسک‌شده",
    noFindings: "رازی پیدا نشد. اسکن پاک خبر خوبی است، اما اثبات نبودن هیچ نشتی نیست.",
    guideTitle: "چطور استفاده کنم؟ (۱ دقیقه)",
    guide: [
      "پوشه‌ای را که می‌خواهید بررسی کنید انتخاب کنید؛ مثلاً یک پروژه یا پوشه‌ی دانلودها.",
      "منتظر اسکن بمانید. فایل‌های بزرگ و باینری با امنیت رد می‌شوند.",
      "فهرست را بخوانید: قرمز یعنی اول اقدام کنید. راز واقعی هرگز نشان داده نمی‌شود.",
      "اگر یافته واقعی است، اول آن کلید را نزد ارائه‌دهنده‌اش عوض کنید؛ پاک‌کردن فایل به‌تنهایی کافی نیست.",
      "بعد دکمه‌ی پاک‌سازی را بزنید: رازها جایگزین می‌شوند و پشتیبان .bak کنار هر فایل می‌ماند.",
    ],
    privacy: "فقط محلی: بدون حساب، بدون تله‌متری و بدون درخواست شبکه. پیوندهای نمادین هرگز دنبال نمی‌شوند.",
    scanning: "در حال اسکن", filesScanned: "فایل اسکن شد", filesSkipped: "رد شد",
    findings: "یافته", truncated: "فهرست نتیجه برای امنیت کوتاه شد.",
    confirmClean: "همه‌ی رازهای پیدا شده جایگزین شوند؟ پشتیبانی حاوی رازهای اصلی کنار هر فایل می‌ماند؛ بعداً حذف یا امنش کنید. اول کلیدهای واقعی را عوض کنید.",
    cleaned: "راز پاک‌شده:", cleanFailed: "پاک‌سازی ناموفق: ",
    scanFailed: "اسکن ناموفق: ", chosen: "انتخاب شد:",
    severity: { critical: "بحرانی", high: "بالا", medium: "متوسط", low: "کم" },
  },
};

let lang = ["en", "fa"].includes(localStorage.getItem("sss-lang")) ? localStorage.getItem("sss-lang") : ((navigator.language || "en").startsWith("fa") ? "fa" : "en");
let report = null;
const $ = (id) => document.getElementById(id);
const t = () => I18N[lang];
const invoke = () => window.__TAURI__.core.invoke;

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t()[el.dataset.i18n] || ""; });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = t()[el.dataset.i18nPh] || ""; });
  $("guide-steps").innerHTML = "";
  t().guide.forEach((s) => { const li = document.createElement("li"); li.textContent = s; $("guide-steps").appendChild(li); });
  $("lang-en").setAttribute("aria-pressed", String(lang === "en"));
  $("lang-fa").setAttribute("aria-pressed", String(lang === "fa"));
  localStorage.setItem("sss-lang", lang);
  if (report) render();
}
$("lang-en").onclick = () => { lang = "en"; applyLang(); };
$("lang-fa").onclick = () => { lang = "fa"; applyLang(); };

function filtered() {
  if (!report) return [];
  const q = $("search").value.trim().toLowerCase();
  const sev = $("severity-filter").value;
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  return [...report.findings].sort((a, b) => order[a.severity] - order[b.severity]).filter((f) =>
    (!sev || f.severity === sev) &&
    (!q || f.path.toLowerCase().includes(q) || f.rule.toLowerCase().includes(q)));
}

function render() {
  $("summary").hidden = false;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  const byRule = {};
  report.findings.forEach((f) => { counts[f.severity]++; byRule[f.rule] = (byRule[f.rule] || 0) + 1; });
  $("cards").innerHTML = "";
  Object.keys(counts).forEach((sev) => {
    const d = document.createElement("div"); d.className = "card";
    const b = document.createElement("b"); b.className = "sev-" + sev; b.textContent = counts[sev];
    const s = document.createElement("span"); s.textContent = t().severity[sev];
    d.append(b, s); $("cards").appendChild(d);
  });
  const max = Math.max(1, ...Object.values(byRule));
  $("chart").innerHTML = "";
  Object.entries(byRule).sort((a, b) => b[1] - a[1]).slice(0, 8).forEach(([rule, n]) => {
    const row = document.createElement("div"); row.className = "bar-row";
    const label = document.createElement("span"); label.textContent = rule;
    const bar = document.createElement("div"); bar.className = "bar";
    const fill = document.createElement("i"); fill.style.width = (n / max * 100) + "%";
    bar.appendChild(fill);
    const num = document.createElement("span"); num.textContent = n;
    row.append(label, bar, num); $("chart").appendChild(row);
  });
  $("scan-meta").textContent =
    `${report.findings.length} ${t().findings} · ${report.files_scanned} ${t().filesScanned} · ${report.files_skipped + (report.files_ignored || 0)} ${t().filesSkipped}` +
    (report.truncated ? " · " + t().truncated : "") +
    (report.errors.length ? " · " + report.errors.join("; ") : "");
  const rows = filtered();
  $("findings").innerHTML = "";
  rows.forEach((f) => {
    const tr = document.createElement("tr");
    const sev = document.createElement("td"); sev.className = "sev-" + f.severity; sev.textContent = t().severity[f.severity];
    const rule = document.createElement("td"); rule.textContent = f.rule;
    const path = document.createElement("td"); path.className = "path"; path.textContent = f.path;
    const line = document.createElement("td"); line.textContent = f.line + ":" + f.column;
    const masked = document.createElement("td"); masked.dir = "ltr"; masked.textContent = f.masked;
    tr.append(sev, rule, path, line, masked);
    $("findings").appendChild(tr);
  });
  $("empty-findings").hidden = rows.length > 0;
  $("clean").disabled = report.findings.length === 0;
}
$("search").oninput = render;
$("severity-filter").onchange = render;

let busy = false;
async function scan(paths) {
  if (!paths || !paths.length || busy) return;
  busy = true;
  $("pick-folder").disabled = $("pick-files").disabled = true;
  $("chosen").textContent = t().chosen + " " + paths.join(", ");
  $("progress-wrap").hidden = false;
  try {
    report = await invoke()("scan", { paths });
    render();
  } catch (e) {
    $("chosen").textContent = t().scanFailed + e;
  } finally {
    $("progress-wrap").hidden = true;
    busy = false;
    $("pick-folder").disabled = $("pick-files").disabled = false;
  }
}

async function pick(directory) {
  let selected;
  try {
    selected = await window.__TAURI__.dialog.open({ directory, multiple: !directory });
  } catch (e) {
    $("chosen").textContent = t().scanFailed + e;
    return;
  }
  if (!selected) return;
  scan(Array.isArray(selected) ? selected : [selected]);
}
$("pick-folder").onclick = () => pick(true);
$("pick-files").onclick = () => pick(false);

$("clean").onclick = async () => {
  if (!report || !(await window.__TAURI__.dialog.confirm(t().confirmClean))) return;
  const paths = [...new Set(report.findings.map((f) => f.path))];
  try {
    const res = await invoke()("redact", { paths });
    $("clean-result").textContent = t().cleaned + " " + res.cleaned + (res.errors.length ? " · " + res.errors.join("; ") : "");
    await scan(paths);
  } catch (e) {
    $("clean-result").textContent = t().cleanFailed + e;
  }
};

$("export-json").onclick = async () => {
  if (!report) return;
  const path = await window.__TAURI__.dialog.save({ defaultPath: "secretscan-report.json", filters: [{ name: "JSON", extensions: ["json"] }] });
  if (!path) return;
  await invoke()("write_report", { path, content: JSON.stringify({ tool: "secretscan-studio", exported_at: new Date().toISOString(), ...report }, null, 2) });
};
$("print").onclick = () => window.print();

if (window.__TAURI__) {
  window.__TAURI__.event.listen("scan-progress", (e) => {
    const { done, total, current } = e.payload;
    $("progress").value = total ? Math.round(done / total * 100) : 0;
    $("progress-text").textContent = `${t().scanning} ${done}/${total} ${current || ""}`;
  });
  window.__TAURI__.event.listen("tauri://drag-drop", (e) => {
    $("drop").classList.remove("over");
    scan(e.payload.paths || []);
  });
  window.__TAURI__.event.listen("tauri://drag-enter", () => $("drop").classList.add("over"));
  window.__TAURI__.event.listen("tauri://drag-leave", () => $("drop").classList.remove("over"));
}
applyLang();
