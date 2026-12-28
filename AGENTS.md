# Agents Guide

Instructions for AI coding agents working on this repository.

## Code Quality

- **Warnings are errors.** `[lints.rust] warnings = "deny"` and `[lints.clippy] all = "deny"` are set in `Cargo.toml`. Do not bypass clippy lints with `#[allow(...)]` — fix the underlying issue instead.
- **Format before committing.** Run `cargo fmt --all` and ensure `cargo fmt --all -- --check` passes.
- **Clippy must pass.** Run `cargo clippy --all-targets -- -D warnings` before committing. Fix all warnings properly — do not suppress them.
- **Test after changes.** Run `cargo test --all` if tests exist. Run `cargo check` at minimum.

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/). Release-please reads these to auto-bump semver.

- `feat:` — new feature (bumps minor)
- `fix:` — bug fix (bumps patch)
- `refactor:` — code restructuring, no behavior change
- `chore:` — build, CI, deps, tooling
- `docs:` — documentation only
- `style:` — formatting, no logic change
- `perf:` — performance improvement
- `test:` — adding or fixing tests

Keep commit messages concise — one line summary, optional body for context. Focus on **why**, not **what**.

## Architecture

- **Firmware offsets are version-centric.** Each `src/firmware/versions/vN.rs` contains ALL library offsets (scenet, libc, libkernel, kernel) for that major firmware version. Adding a new firmware means editing one file.
- **Each firmware version is unique.** Never assume two firmware versions share PLT layouts or offsets. Never global-replace hex values across version files.
- **Payload binaries are embedded.** `external/*.bin` and `external/*.elf` are compiled into the binary via `include_bytes!()`. No external files needed at runtime.
- **ROP chains use the builder pattern.** `RopBuilder` in `src/rop/builder.rs` handles firmware-aware gadget selection. Chains are built by calling methods, not by manual byte packing.

## Testing Against Hardware

- Each exploit attempt costs a full PS5 reboot cycle if it crashes. Trace ROP chains gadget-by-gadget before testing on hardware.
- Use `--dry-run` to validate the ASLR bypass and GOT leak without sending the full exploit.
- Use `-vv` for trace-level logging to debug packet-level issues.

## CI/CD

- CI runs on push to `main` and on PRs: format check, clippy, tests, then cross-platform builds (x64/arm64 Linux, x64/arm64 Windows).
- Releases are automated via release-please from conventional commit messages.
- The elfldr git submodule is reference source only — CI does not need to clone it.
