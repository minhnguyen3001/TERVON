# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from flask_cors import cross_origin


@cross_origin(origins=["*"], supports_credentials=True)
def profile():
    return {}
