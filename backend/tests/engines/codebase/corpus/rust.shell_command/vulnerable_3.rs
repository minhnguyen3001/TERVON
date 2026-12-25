// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use tokio::process::Command;

async fn ping(host: String) {
    let _ = Command::new("/bin/sh").args(&["-lc", &host]).spawn();
}
