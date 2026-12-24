// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
class Shell {
    Process run(String cmd) throws Exception {
        return new ProcessBuilder("sh", "-c", cmd).start();
    }
}
