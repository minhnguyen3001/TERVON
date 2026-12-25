// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use std::process::Command;

fn archive(name: &str) {
    let _ = Command::new("tar").args(["czf", "out.tgz", name]).status();
}
