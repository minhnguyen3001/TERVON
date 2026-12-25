// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

async fn main_server() -> std::io::Result<()> {
    actix_web::HttpServer::new(app).bind(("127.0.0.1", 8080))?.run().await
}
