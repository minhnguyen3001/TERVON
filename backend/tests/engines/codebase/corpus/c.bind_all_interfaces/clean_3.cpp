// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <arpa/inet.h>

void listen_one(sockaddr_in &a, const char *ip) {
    inet_pton(AF_INET, ip, &a.sin_addr);
}
