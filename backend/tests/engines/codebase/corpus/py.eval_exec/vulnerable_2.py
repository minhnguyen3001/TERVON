# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def apply_formula(formula, row):
    scope = {"row": row}
    exec(f"result = {formula}", scope)
    return scope["result"]
