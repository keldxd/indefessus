//! What the process itself exits with. The command tests in `src/main.rs` check the code each
//! command returns; this is the only test that sees `main` turn a result into an exit status.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn indefessus(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_indefessus")).current_dir(dir).args(args).output().unwrap()
}

/// A new, empty working folder.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("indefessus-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn an_unknown_option_exits_2() {
    let dir = folder("usage");
    for args in [["check", "--no-such-option"], ["report", "--exit-codes=yes"]] {
        let out = indefessus(&dir, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// An error outside a run is 1, with or without `--exit-codes`: never a run outcome.
#[test]
fn an_error_outside_a_run_exits_1_with_the_flag() {
    let dir = folder("no-runs");
    let init = indefessus(&dir, &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    for args in [["check", "--exit-codes"], ["report", "--exit-codes"], ["check", "--json=x.json"]] {
        let out = indefessus(&dir, &args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("No runs yet"), "{args:?}: {stderr}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
