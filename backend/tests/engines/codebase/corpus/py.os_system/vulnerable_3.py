# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import os


def list_folder(folder):
    return os.popen("ls " + folder).read()
