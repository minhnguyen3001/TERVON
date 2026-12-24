# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def evaluate(model, loader):
    model.eval()
    return [model(batch) for batch in loader]
