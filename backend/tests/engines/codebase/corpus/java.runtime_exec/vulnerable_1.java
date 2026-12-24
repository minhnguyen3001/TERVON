// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
class Pinger {
    Process ping(String host) throws Exception {
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
