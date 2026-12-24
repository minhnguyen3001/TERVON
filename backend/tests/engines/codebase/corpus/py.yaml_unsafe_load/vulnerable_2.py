# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import yaml


def read_config(path):
    with open(path) as f:
        return yaml.load(f, Loader=yaml.FullLoader)
