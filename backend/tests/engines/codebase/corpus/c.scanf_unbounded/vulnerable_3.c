// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <stdio.h>

int read_record(FILE *f, char *buf) {
    return fscanf(f, "%[^\n]", buf);
}
