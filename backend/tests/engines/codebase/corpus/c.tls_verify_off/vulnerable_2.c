// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <curl/curl.h>

void insecure(CURL *h) {
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);
}
