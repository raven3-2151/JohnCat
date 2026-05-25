use serde_json::Value;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};
use tauri::Manager;

const SIDECAR_BYTES: &[u8] =
    include_bytes!("../binaries/johncat-sidecar-x86_64-pc-windows-msvc.exe");
const ROCKYOU_BYTES: &[u8] = include_bytes!("../../../dictionary/rockyou.txt");
const RUNTIME_ID: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "-",
    env!("JOHNCAT_EMBEDDED_RUNTIME_ID")
);

fn local_app_data_dir() -> Result<PathBuf, String> {
    env::var_os("LOCALAPPDATA")
        .or_else(|| env::var_os("APPDATA"))
        .map(PathBuf::from)
        .ok_or_else(|| "无法定位 LOCALAPPDATA 或 APPDATA，不能释放内嵌运行资源。".to_string())
}

fn runtime_dir() -> Result<PathBuf, String> {
    Ok(local_app_data_dir()?
        .join("JohnCat")
        .join("embedded-runtime")
        .join(RUNTIME_ID))
}

fn write_embedded_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path.exists() {
        if let Ok(metadata) = path.metadata() {
            if metadata.len() == bytes.len() as u64 {
                return Ok(());
            }
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let temp_path = path.with_extension("tmp");
    fs::write(&temp_path, bytes)?;
    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(temp_path, path)?;
    Ok(())
}

fn ensure_embedded_runtime() -> Result<PathBuf, String> {
    let dir = runtime_dir()?;
    write_embedded_file(&dir.join("johncat-sidecar.exe"), SIDECAR_BYTES)
        .map_err(|error| format!("释放 johncat-sidecar.exe 失败：{error}"))?;
    write_embedded_file(&dir.join("dictionary").join("rockyou.txt"), ROCKYOU_BYTES)
        .map_err(|error| format!("释放内置字典失败：{error}"))?;
    Ok(dir)
}

fn run_sidecar(action: String, payload_text: String) -> Result<Value, String> {
    let runtime_dir = ensure_embedded_runtime()?;
    let sidecar_exe = runtime_dir.join("johncat-sidecar.exe");

    let output = Command::new(&sidecar_exe)
        .args([action, payload_text])
        .current_dir(&runtime_dir)
        .env("JOHNCAT_RESOURCE_DIR", &runtime_dir)
        .output()
        .map_err(|error| format!("启动内嵌 sidecar 失败：{error}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() && stdout.is_empty() {
        return Err(if stderr.is_empty() {
            format!("sidecar exited with status {:?}", output.status)
        } else {
            stderr
        });
    }

    serde_json::from_str(&stdout).map_err(|error| {
        if stderr.is_empty() {
            format!("sidecar returned invalid JSON: {error}; stdout={stdout}")
        } else {
            format!("sidecar returned invalid JSON: {error}; stdout={stdout}; stderr={stderr}")
        }
    })
}

#[tauri::command]
async fn sidecar(action: String, payload: Value) -> Result<Value, String> {
    let payload_text = serde_json::to_string(&payload).map_err(|error| error.to_string())?;
    tauri::async_runtime::spawn_blocking(move || run_sidecar(action, payload_text))
        .await
        .map_err(|error| format!("sidecar task failed: {error}"))?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![sidecar])
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("JohnCat");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running JohnCat");
}
