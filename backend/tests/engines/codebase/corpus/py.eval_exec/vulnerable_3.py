# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import builtins


def handle(request):
    return builtins.eval(request.args["q"])
