# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import tempfile


def scratch_file():
    fd, path = tempfile.mkstemp()
    return fd, path
