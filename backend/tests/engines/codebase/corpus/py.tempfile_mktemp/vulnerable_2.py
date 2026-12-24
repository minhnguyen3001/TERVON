# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import tempfile


def export_path(folder):
    return tempfile.mktemp(suffix=".csv", dir=folder)
