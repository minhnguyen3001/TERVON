// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <stdarg.h>
#include <stdio.h>

void log_to(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsprintf(buf, fmt, ap);
    va_end(ap);
}
