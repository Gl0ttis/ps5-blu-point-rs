use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let shellcode_dir = manifest_dir.join("shellcode");

    println!("cargo:rerun-if-changed=shellcode/src/");
    println!("cargo:rerun-if-changed=shellcode/Cargo.toml");
    println!("cargo:rerun-if-changed=shellcode/flat.ld");

    let status = Command::new("cargo")
        .args([
            "build",
            "--release",
            "--target",
            "x86_64-unknown-none",
            "--manifest-path",
            shellcode_dir.join("Cargo.toml").to_str().unwrap(),
        ])
        .env("CARGO_TARGET_DIR", shellcode_dir.join("target"))
        .status()
        .expect("Failed to build shellcode crate");

    if !status.success() {
        panic!("Shellcode crate build failed");
    }

    let lib_path = shellcode_dir.join("target/x86_64-unknown-none/release/libshellcode.a");
    let flat_ld = shellcode_dir.join("flat.ld");
    let lld = find_lld();

    let (bin, offset) = build_flat_bin(&lld, &lib_path, &flat_ld, "mega3", &out_dir);
    std::fs::write(out_dir.join("post_esc_nkexp.bin"), &bin).unwrap();
    println!(
        "cargo:warning=Built mega3: {} bytes, entry at 0x{:x}",
        bin.len(),
        offset
    );

    let (bin, offset) = build_flat_bin(&lld, &lib_path, &flat_ld, "post_return_repair", &out_dir);
    std::fs::write(out_dir.join("post_return_repair.bin"), &bin).unwrap();
    println!(
        "cargo:warning=Built post_return_repair: {} bytes, entry at 0x{:x}",
        bin.len(),
        offset
    );
}

fn find_lld() -> String {
    let candidates = [
        "ld.lld",
        "ld.lld-21",
        "ld.lld-18",
        "ld.lld-17",
        "ld.lld-16",
        "rust-lld",
    ];
    for name in candidates {
        if Command::new(name).arg("--version").output().is_ok() {
            return name.to_string();
        }
    }

    if let Ok(home) =
        env::var("RUSTUP_HOME").or_else(|_| env::var("HOME").map(|h| format!("{h}/.rustup")))
    {
        let toolchain_lld = PathBuf::from(&home)
            .join("toolchains")
            .join("stable-x86_64-unknown-linux-gnu")
            .join("lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld");
        if toolchain_lld.exists() {
            return toolchain_lld.to_string_lossy().to_string();
        }
    }

    panic!("ld.lld not found — install LLVM/LLD or ensure rust-lld is in PATH");
}

fn build_flat_bin(
    lld: &str,
    lib: &std::path::Path,
    ld_script: &std::path::Path,
    entry: &str,
    out_dir: &std::path::Path,
) -> (Vec<u8>, u64) {
    let elf_path = out_dir.join(format!("{entry}.elf"));

    // Link as ELF to get symbol offsets
    let status = Command::new(lld)
        .args([
            "-T",
            ld_script.to_str().unwrap(),
            "-e",
            entry,
            "--gc-sections",
            lib.to_str().unwrap(),
            "-o",
            elf_path.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("Failed to run {lld}: {e}"));

    if !status.success() {
        panic!("Failed to link ELF for {entry}");
    }

    // Get entry point offset from ELF
    let nm_output = Command::new("nm")
        .args(["-n", elf_path.to_str().unwrap()])
        .output()
        .expect("nm not found");
    let nm_str = String::from_utf8_lossy(&nm_output.stdout);
    let entry_offset = nm_str
        .lines()
        .find(|l| l.ends_with(&format!(" T {entry}")))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())
        .unwrap_or_else(|| panic!("{entry} symbol not found in ELF"));

    // Convert to flat binary
    let bin_path = out_dir.join(format!("{entry}.flat"));
    let status = Command::new("objcopy")
        .args([
            "-O",
            "binary",
            elf_path.to_str().unwrap(),
            bin_path.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("objcopy failed: {e}"));

    if !status.success() {
        // Try llvm-objcopy as fallback
        let status = Command::new("llvm-objcopy")
            .args([
                "-O",
                "binary",
                elf_path.to_str().unwrap(),
                bin_path.to_str().unwrap(),
            ])
            .status()
            .unwrap_or_else(|e| panic!("Neither objcopy nor llvm-objcopy found: {e}"));
        if !status.success() {
            panic!("Failed to objcopy flat binary for {entry}");
        }
    }

    let bin = std::fs::read(&bin_path).unwrap();

    // Write the entry offset as a Rust const
    let const_name = format!("{}_ENTRY_OFFSET", entry.to_uppercase());
    std::fs::write(
        out_dir.join(format!("{entry}_offset.rs")),
        format!("pub const {const_name}: u64 = 0x{entry_offset:x};\n"),
    )
    .unwrap();

    let _ = std::fs::remove_file(&elf_path);
    let _ = std::fs::remove_file(&bin_path);

    (bin, entry_offset)
}
