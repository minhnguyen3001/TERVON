# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import subprocess


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], check=False).returncode
