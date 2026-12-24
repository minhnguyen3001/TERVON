# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from pickle import loads


def from_queue(message):
    return loads(message.body)
