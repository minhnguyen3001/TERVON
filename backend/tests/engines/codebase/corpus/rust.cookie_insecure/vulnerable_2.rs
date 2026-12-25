// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn layer(store: MemoryStore) -> SessionManagerLayer<MemoryStore> {
    SessionManagerLayer::new(store).with_secure(false)
}
