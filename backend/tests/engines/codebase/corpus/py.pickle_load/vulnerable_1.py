# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import pickle


def restore(request):
    return pickle.loads(request.data)
