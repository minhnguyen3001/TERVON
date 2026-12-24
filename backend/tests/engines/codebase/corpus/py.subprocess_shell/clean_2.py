# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import subprocess


def disk_usage():
    return subprocess.run("df -h", shell=True, capture_output=True)
