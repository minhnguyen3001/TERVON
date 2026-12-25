// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use std::process::Command;

fn uptime() {
    let _ = Command::new("sh").arg("-c").arg("uptime | cut -d, -f1").output();
}
