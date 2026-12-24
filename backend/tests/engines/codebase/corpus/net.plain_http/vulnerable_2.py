# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import urllib.request


def fetch_status():
    return urllib.request.urlopen("http://status.acme-corp.io/health").read()
