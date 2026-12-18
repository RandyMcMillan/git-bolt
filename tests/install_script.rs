#![cfg(unix)]
include!("../tools/require_nextest.rs");

use std::path::Path;
use std::process::Command;

#[test]
fn install_script_offline_tests_pass() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/test_install.sh");
    let out = Command::new("sh").arg(script).output().expect("run sh tools/test_install.sh");
    assert!(out.status.success(), "tools/test_install.sh failed, got {:?}: stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}
