# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import random
import string


def make_token(n=32):
    return "".join(random.choice(string.ascii_letters) for _ in range(n))
