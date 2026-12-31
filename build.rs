use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    println!("cargo:rerun-if-changed=shellcode/src/");
    println!("cargo:rerun-if-changed=shellcode/Cargo.toml");
    println!("cargo:rerun-if-changed=shellcode/flat.ld");

    // Allow pre-built shellcode bins via SHELLCODE_DIR env var (for cross-compilation CI)
    if let Ok(prebuilt) = env::var("SHELLCODE_DIR") {
        let dir = PathBuf::from(prebuilt);
        for name in [
            "post_esc_nkexp.bin",
            "post_return_repair.bin",
            "mega3_offset.rs",
            "post_return_repair_offset.rs",
        ] {
            let src = dir.join(name);
            let dst = out_dir.join(name);
            std::fs::copy(&src, &dst)
                .unwrap_or_else(|e| panic!("Failed to copy {}: {e}", src.display()));
        }
        println!(
            "cargo:warning=Using pre-built shellcode from {}",
            dir.display()
        );
        return;
    }

    let shellcode_dir = manifest_dir.join("shellcode");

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
    std::fs::write(
        out_dir.join("mega3_offset.rs"),
        format!("#[allow(dead_code)]\npub const MEGA3_ENTRY_OFFSET: u64 = 0x{offset:x};\n"),
    )
    .unwrap();
    println!(
        "cargo:warning=Built mega3: {} bytes, entry at 0x{offset:x}",
        bin.len()
    );

    let (bin, offset) = build_flat_bin(&lld, &lib_path, &flat_ld, "post_return_repair", &out_dir);
    std::fs::write(out_dir.join("post_return_repair.bin"), &bin).unwrap();
    std::fs::write(
        out_dir.join("post_return_repair_offset.rs"),
        format!(
            "#[allow(dead_code)]\npub const POST_RETURN_REPAIR_ENTRY_OFFSET: u64 = 0x{offset:x};\n"
        ),
    )
    .unwrap();
    println!(
        "cargo:warning=Built post_return_repair: {} bytes, entry at 0x{offset:x}",
        bin.len()
    );
}

struct Lld {
    path: String,
    extra_args: Vec<String>,
}

fn find_lld() -> Lld {
    let ext = if cfg!(windows) { ".exe" } else { "" };

    for name in ["ld.lld", "ld.lld-21", "ld.lld-18", "ld.lld-17", "ld.lld-16"] {
        if Command::new(name).arg("--version").output().is_ok() {
            return Lld {
                path: name.to_string(),
                extra_args: vec![],
            };
        }
    }

    if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output() {
        let sysroot = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let rustlib = PathBuf::from(&sysroot).join("lib/rustlib");
        if let Ok(entries) = std::fs::read_dir(&rustlib) {
            for entry in entries.flatten() {
                let ld_lld = entry.path().join(format!("bin/gcc-ld/ld.lld{ext}"));
                if ld_lld.exists() {
                    return Lld {
                        path: ld_lld.to_string_lossy().to_string(),
                        extra_args: vec![],
                    };
                }
                let rust_lld = entry.path().join(format!("bin/rust-lld{ext}"));
                if rust_lld.exists() {
                    return Lld {
                        path: rust_lld.to_string_lossy().to_string(),
                        extra_args: vec!["-flavor".to_string(), "gnu".to_string()],
                    };
                }
            }
        }
    }

    panic!("ld.lld not found -- install LLVM/LLD or ensure rust-lld is in PATH");
}

fn build_flat_bin(
    lld: &Lld,
    lib: &std::path::Path,
    ld_script: &std::path::Path,
    entry: &str,
    out_dir: &std::path::Path,
) -> (Vec<u8>, u64) {
    let elf_path = out_dir.join(format!("{entry}.elf"));
    let bin_path = out_dir.join(format!("{entry}.flat"));

    // Link as ELF first to get the entry point offset
    let status = Command::new(&lld.path)
        .args(&lld.extra_args)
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
        .unwrap_or_else(|e| panic!("Failed to run {}: {e}", lld.path));

    if !status.success() {
        panic!("Failed to link ELF for {entry}");
    }

    // Read ELF entry point from header (offset 0x18 in ELF64)
    let elf_data = std::fs::read(&elf_path).unwrap();
    let entry_offset = u64::from_le_bytes(elf_data[0x18..0x20].try_into().unwrap());

    // Link again as flat binary
    let status = Command::new(&lld.path)
        .args(&lld.extra_args)
        .args([
            "-T",
            ld_script.to_str().unwrap(),
            "--oformat=binary",
            "-e",
            entry,
            "--gc-sections",
            lib.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("Failed to run {}: {e}", lld.path));

    if !status.success() {
        panic!("Failed to link flat binary for {entry}");
    }

    let bin = std::fs::read(&bin_path).unwrap();
    let _ = std::fs::remove_file(&elf_path);
    let _ = std::fs::remove_file(&bin_path);

    (bin, entry_offset)
}
