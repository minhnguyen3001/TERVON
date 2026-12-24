# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import requests


def session(ca_bundle):
    s = requests.Session()
    s.verify = ca_bundle
    return s
