// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <stdio.h>

FILE *scratch(void) {
    char name[L_tmpnam];
    tmpnam(name);
    return fopen(name, "w");
}
