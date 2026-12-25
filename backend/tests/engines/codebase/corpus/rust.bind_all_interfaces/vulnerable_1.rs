// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

async fn serve() {
    let l = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    drop(l);
}
