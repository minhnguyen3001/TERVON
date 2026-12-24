# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import requests


def fetch(url):
    return requests.get(url, verify="/etc/ssl/certs/internal-ca.pem")
