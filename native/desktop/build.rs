fn main() {
    println!("cargo:rerun-if-changed=ui/main.slint");
    println!("cargo:rerun-if-changed=ui/SmartRoute.ico");
    println!("cargo:rerun-if-changed=ui/SmartRoute.png");
    // Embedded action/status SVG resources and country sprite.
    println!("cargo:rerun-if-changed=ui");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let target = std::env::var("TARGET").unwrap();
        // MSVC resource compiler from the Windows SDK; the app has no Python
        // or separate icon file dependency at runtime.
        let rc = cc::windows_registry::find_tool(&target, "rc.exe")
            .expect("Windows SDK resource compiler");
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        let res = out.join("SmartRoute.res");
        let script = out.join("SmartRoute.rc");
        let icon = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("ui/SmartRoute.ico");
        std::fs::write(
            &script,
            format!(
                "1 ICON \"{}\"\n",
                icon.display().to_string().replace('\\', "\\\\")
            ),
        )
        .unwrap();
        let status = rc
            .to_command()
            .arg("/nologo")
            .arg(format!("/fo{}", res.display()))
            .arg(&script)
            .status()
            .expect("rc.exe");
        assert!(status.success(), "resource compilation failed");
        println!("cargo:rustc-link-arg={}", res.display());
    }
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("compile native Slint UI");
}
