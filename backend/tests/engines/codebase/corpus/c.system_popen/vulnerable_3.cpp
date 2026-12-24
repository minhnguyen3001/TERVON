// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <cstdlib>
#include <string>

int remove_dir(const std::string &dir) {
    return std::system(("rm -rf " + dir).c_str());
}
