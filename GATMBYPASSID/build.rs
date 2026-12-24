fn main() {
    println!("cargo:rerun-if-changed=app.ico");
    println!("cargo:rerun-if-changed=app.manifest");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("app.ico");
    res.set_manifest_file("app.manifest");

    // The GNU target needs MinGW's windres/ar. If they are not on PATH but the
    // default MinGW-w64 installation exists, point winresource at it directly.
    let mingw_bin = std::path::Path::new("C:\\mingw64\\bin");
    if mingw_bin.is_dir() {
        let path_has = |exe: &str| {
            std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).any(|dir| dir.join(exe).is_file()))
                .unwrap_or(false)
        };
        if !path_has("windres.exe") {
            let p = mingw_bin.join("windres.exe");
            if p.is_file() {
                res.set_windres_path(&p.to_string_lossy());
            }
        }
        if !path_has("ar.exe") {
            let p = mingw_bin.join("ar.exe");
            if p.is_file() {
                res.set_ar_path(&p.to_string_lossy());
            }
        }
    }

    res.compile().expect("winresource embed failed");
}
