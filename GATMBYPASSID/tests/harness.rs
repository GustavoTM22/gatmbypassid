use std::process::Command;

#[test]
fn harness_reports_20_identifiers() {
    let exe = env!("CARGO_BIN_EXE_GATMBYPASSID");
    let out = Command::new(exe)
        .args(["--json", "Harness"])
        .output()
        .expect("run GATMBYPASSID binary");
    assert!(out.status.success(), "harness command failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("parse harness JSON output");
    let checks = v
        .get("checks")
        .and_then(|c| c.as_array())
        .expect("checks array in harness report");
    assert_eq!(checks.len(), 20, "expected 20 identifier checks");
    for c in checks {
        assert!(c.get("key").is_some(), "check missing key");
        assert!(c.get("source").is_some(), "check missing source");
        assert!(c.get("valid").expect("valid flag").is_boolean(), "check missing valid flag");
        assert!(c.get("reason").expect("reason").is_string(), "check missing reason");
    }
    let summary = v.get("summary").expect("summary in harness report");
    assert_eq!(summary.get("total").and_then(|x| x.as_u64()), Some(20));
}
