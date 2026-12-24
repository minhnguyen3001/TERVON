# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import subprocess


def history(ref):
    return subprocess.check_output(["git", "log", ref])
