# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import yaml


def read_config(text):
    return yaml.load(text, Loader=yaml.SafeLoader)
