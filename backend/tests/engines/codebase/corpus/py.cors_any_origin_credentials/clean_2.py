# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

ORIGINS = ["https://app.example"]


def build():
    app = FastAPI()
    app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_credentials=True)
    return app
