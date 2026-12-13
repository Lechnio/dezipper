// Author: Lechnio (https://github.com/Lechnio)
//! Build steps: compiles signatures.toml into a Rust table (see
//! src/signature_compile.rs) and embeds the program icon into dezipper.exe
//! (Windows only).

#[path = "src/signature_compile.rs"]
mod signature_compile;

use std::path::Path;

const SIGNATURES: &str = "signatures.toml";

fn main() {
    println!("cargo:rerun-if-changed={SIGNATURES}");
    println!("cargo:rerun-if-changed=src/signature_compile.rs");
    println!("cargo:rerun-if-changed=assets/dezipper.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    let source = std::fs::read_to_string(SIGNATURES).unwrap_or_else(|e| panic!("cannot read {SIGNATURES}: {e}"));
    let code = signature_compile::compile(&source).unwrap_or_else(|e| panic!("\n\n{SIGNATURES}: {e}\n\n"));
    let out = Path::new(&std::env::var("OUT_DIR").unwrap()).join("signatures.rs");
    std::fs::write(out, code).unwrap();

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("assets/dezipper.rc", embed_resource::NONE).manifest_optional().unwrap();
    }
}
