# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import ssl


def context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    return ctx
