// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <stdarg.h>
#include <stdio.h>

void log_to(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, size, fmt, ap);
    va_end(ap);
}
