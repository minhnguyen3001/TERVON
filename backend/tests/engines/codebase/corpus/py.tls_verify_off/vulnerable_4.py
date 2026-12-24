# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import requests


def session():
    s = requests.Session()
    s.verify = False
    return s
