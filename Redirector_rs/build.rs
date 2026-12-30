use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let nfapi_lib_dir = manifest_dir
        .join("..")
        .join("Redirector")
        .join("lib");

    let nfapi_lib_dir = nfapi_lib_dir
        .canonicalize()
        .unwrap_or(nfapi_lib_dir);

    // Strip extended-length path prefix \\?\ which link.exe sometimes dislikes in LIBPATH
    let dir_str = nfapi_lib_dir.to_string_lossy();
    let clean_dir = dir_str.strip_prefix(r"\\?\").unwrap_or(&dir_str);

    println!("cargo:rustc-link-search=native={clean_dir}");
    println!("cargo:rustc-link-lib=nfapi");
    println!("cargo:rustc-link-lib=ws2_32");
    println!("cargo:rustc-link-lib=winmm");
    println!("cargo:rustc-link-lib=kernel32");

    println!(
        "cargo:rerun-if-changed={}",
        nfapi_lib_dir.join("nfapi.lib").display()
    );
}
