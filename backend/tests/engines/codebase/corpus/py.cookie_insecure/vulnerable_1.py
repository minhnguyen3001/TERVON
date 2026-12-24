# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def login(response, sid):
    response.set_cookie("sid", sid, secure=False)
    return response
