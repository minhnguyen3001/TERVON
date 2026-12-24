// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <netinet/in.h>

void listen_all(sockaddr_in &a) {
    a.sin_addr.s_addr = INADDR_ANY;
}
