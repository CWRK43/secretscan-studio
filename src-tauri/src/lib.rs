use secretscan_core::{redact_path, scan_paths};
use serde::Serialize;
use tauri::Emitter;

#[derive(Serialize, Clone)]
struct FindingDto {
    path: String,
    line: usize,
    column: usize,
    rule: String,
    severity: String,
    masked: String,
}

#[derive(Serialize)]
struct ScanDto {
    findings: Vec<FindingDto>,
    files_scanned: usize,
    files_skipped: usize,
    files_ignored: usize,
    errors: Vec<String>,
    truncated: bool,
}

#[derive(Serialize, Clone)]
struct Progress {
    done: usize,
    total: usize,
    current: String,
}

const MAX_ROOTS: usize = 200;

fn validate_roots(paths: Vec<String>) -> Result<Vec<String>, String> {
    if paths.is_empty() {
        return Err("no paths".into());
    }
    if paths.len() > MAX_ROOTS {
        return Err("too many paths".into());
    }
    for p in &paths {
        if p.is_empty() || p.len() > 4096 || p.contains('\0') {
            return Err("invalid path".into());
        }
    }
    Ok(paths)
}

#[tauri::command]
async fn scan(app: tauri::AppHandle, paths: Vec<String>) -> Result<ScanDto, String> {
    let paths = validate_roots(paths)?;
    let report = tauri::async_runtime::spawn_blocking(move || {
        scan_paths(&paths, |done, total, current| {
            if done % 50 != 0 && done != total {
                return;
            }
            let _ = app.emit(
                "scan-progress",
                Progress {
                    done,
                    total,
                    current: current.to_string(),
                },
            );
        })
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(ScanDto {
        findings: report
            .findings
            .into_iter()
            .map(|f| FindingDto {
                path: f.path,
                line: f.line,
                column: f.column,
                rule: f.rule,
                severity: f.severity,
                masked: f.masked,
            })
            .collect(),
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        files_ignored: report.files_ignored,
        errors: report.errors,
        truncated: report.truncated,
    })
}

#[derive(Serialize)]
struct RedactDto {
    cleaned: usize,
    errors: Vec<String>,
}

#[tauri::command]
async fn redact(paths: Vec<String>) -> Result<RedactDto, String> {
    if paths.is_empty() || paths.len() > 5000 {
        return Err("invalid path count".into());
    }
    for p in &paths {
        if p.is_empty() || p.len() > 4096 || p.contains('\0') {
            return Err("invalid path".into());
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut cleaned = 0usize;
        let mut errors = Vec::new();
        for p in &paths {
            match redact_path(p) {
                Ok(n) => cleaned += n,
                Err(e) => errors.push(format!("{p}: {e}")),
            }
        }
        RedactDto { cleaned, errors }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn write_report(path: String, content: String) -> Result<(), String> {
    if !path.to_ascii_lowercase().ends_with(".json") || content.len() > 20_000_000 {
        return Err("invalid report".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        std::fs::write(&path, content).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![scan, redact, write_report])
        .run(tauri::generate_context!())
        .expect("error while running SecretScan Studio");
}
