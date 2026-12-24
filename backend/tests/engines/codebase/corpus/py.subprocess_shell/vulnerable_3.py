# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import subprocess


def unpack(archive, target):
    subprocess.Popen("tar xf " + archive, shell=True, cwd=target).wait()
