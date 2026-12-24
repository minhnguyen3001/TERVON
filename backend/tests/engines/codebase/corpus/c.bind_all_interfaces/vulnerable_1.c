// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <netinet/in.h>

void any_addr(struct sockaddr_in *a, int port) {
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = htonl(INADDR_ANY);
    a->sin_port = htons(port);
}
