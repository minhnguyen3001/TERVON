# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def add_headers(response, origin):
    response.headers["Access-Control-Allow-Origin"] = origin
    return response
