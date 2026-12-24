# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from tempfile import mktemp


def scratch_file():
    name = mktemp()
    return open(name, "w")
