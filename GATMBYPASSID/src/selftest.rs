pub fn run() -> bool {
    let report = crate::core::harness::collect();
    if report.checks.len() != 20 {
        return false;
    }
    for c in &report.checks {
        if c.source.trim().is_empty() {
            return false;
        }
    }
    true
}
