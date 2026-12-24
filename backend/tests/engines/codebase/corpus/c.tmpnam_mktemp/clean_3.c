// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <stdlib.h>

char *scratch_dir(void) {
    static char name[] = "/tmp/jobXXXXXX";
    return mkdtemp(name);
}
