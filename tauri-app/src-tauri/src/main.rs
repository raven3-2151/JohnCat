use serde_json::Value;
use tauri::Manager;
use tauri_plugin_shell::ShellExt;

#[tauri::command]
async fn sidecar(app: tauri::AppHandle, action: String, payload: Value) -> Result<Value, String> {
    let payload_text = serde_json::to_string(&payload).map_err(|error| error.to_string())?;
    let mut command = app
        .shell()
        .sidecar("johncat-sidecar")
        .map_err(|error| error.to_string())?;

    if let Ok(resource_dir) = app.path().resource_dir() {
        command = command.env("JOHNCAT_RESOURCE_DIR", resource_dir);
    }

    let output = command
        .args([action, payload_text])
        .output()
        .await
        .map_err(|error| error.to_string())?;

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

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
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
