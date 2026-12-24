# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import yaml
from yaml import CSafeLoader


def read_config(f):
    return yaml.load(f, Loader=CSafeLoader)
