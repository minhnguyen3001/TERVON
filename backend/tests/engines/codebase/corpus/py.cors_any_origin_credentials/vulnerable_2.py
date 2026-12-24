# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware


def build():
    app = FastAPI()
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"]
    )
    return app
