fn main() {
    println!("cargo:rerun-if-changed=ui/main.slint");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/main.slint", config)
        .expect("compile native Slint UI");
}
