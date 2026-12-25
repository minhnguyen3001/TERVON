// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use std::process::Command;

fn archive(name: &str) {
    let _ = Command::new("bash")
        .args(["-c", &format!("tar czf out.tgz {}", name)])
        .status();
}
