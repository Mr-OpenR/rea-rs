use std::path::PathBuf;
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_rea-rs"))
        .args(args)
        .output()
        .expect("rea-rs binary runs");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn inspects_elf32_fixture_with_auto_detection() {
    let path = fixture("synthetic-elf32-shared.so");
    let (code, stdout, stderr) = run(&["inspect-imports", path.to_str().expect("utf-8 path")]);

    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains(r#""format":"ELF32""#), "{stdout}");
    assert!(stdout.contains(r#""needed":["libfoo.so.1"]"#), "{stdout}");
    assert!(
        stdout.contains(r#""coverage":{"status":"complete","imports":2,"issues":0}"#),
        "{stdout}"
    );
}

#[test]
fn inspects_two_level_mach_o_fixture() {
    let path = fixture("synthetic-macho64-two-level.bin");
    let (code, stdout, stderr) = run(&["inspect-imports", path.to_str().expect("utf-8 path")]);

    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains(r#""format":"Mach-O 64-bit""#), "{stdout}");
    assert!(stdout.contains(r#""library":"dynamic_lookup""#), "{stdout}");
    assert!(
        stdout.contains(r#""library":"/usr/lib/libz.dylib""#),
        "{stdout}"
    );
}

#[test]
fn flat_namespace_mach_o_reports_null_library() {
    let path = fixture("synthetic-macho64-flat.bin");
    let (code, stdout, _) = run(&["inspect-imports", path.to_str().expect("utf-8 path")]);

    assert_eq!(code, 0);
    assert!(
        stdout.contains(r#""two_level_namespace":false"#),
        "{stdout}"
    );
    assert!(stdout.contains(r#""library":null"#), "{stdout}");
}

#[test]
fn rejects_unrecognized_files_with_exit_code_two() {
    let path = fixture("../README.md");
    let (code, stdout, stderr) = run(&["inspect-imports", path.to_str().expect("utf-8 path")]);

    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(stderr.contains("unrecognized file format"), "{stderr}");
}

#[test]
fn enforces_max_imports_from_the_command_line() {
    let path = fixture("synthetic-elf32-shared.so");
    let (code, _, stderr) = run(&[
        "inspect-imports",
        path.to_str().expect("utf-8 path"),
        "--max-imports",
        "1",
    ]);

    assert_eq!(code, 2);
    assert!(
        stderr.contains("max_imports allowance of 1 exceeded"),
        "{stderr}"
    );
}

#[test]
fn prints_usage_for_unknown_commands() {
    let (code, _, stderr) = run(&["frobnicate", "x"]);

    assert_eq!(code, 2);
    assert!(stderr.contains("unknown command"), "{stderr}");
}
