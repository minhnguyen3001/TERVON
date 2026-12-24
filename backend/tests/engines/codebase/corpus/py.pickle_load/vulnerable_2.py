# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import pickle


def load_cache(path):
    with open(path, "rb") as f:
        return pickle.load(f)
