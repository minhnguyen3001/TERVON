# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import os
import uvicorn


def main(app):
    uvicorn.run(app, host=os.environ.get("HOST", "localhost"))
