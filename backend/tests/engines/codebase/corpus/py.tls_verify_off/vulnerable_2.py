# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import requests


def send(url, payload):
    return requests.post(url, json=payload, verify=False, timeout=5)
