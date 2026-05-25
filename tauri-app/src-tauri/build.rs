fn main() {
    let sidecar_path = "binaries/johncat-sidecar-x86_64-pc-windows-msvc.exe";
    let dictionary_path = "../../dictionary/rockyou.txt";

    println!("cargo:rerun-if-changed={sidecar_path}");
    println!("cargo:rerun-if-changed={dictionary_path}");

    let sidecar_id = file_fingerprint(sidecar_path);
    let dictionary_id = file_fingerprint(dictionary_path);
    println!("cargo:rustc-env=JOHNCAT_EMBEDDED_RUNTIME_ID={sidecar_id}-{dictionary_id}");

    tauri_build::build()
}

fn file_fingerprint(path: &str) -> String {
    let Ok(metadata) = std::fs::metadata(path) else {
        return "missing".to_string();
    };
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format!("{}-{modified}", metadata.len())
}
