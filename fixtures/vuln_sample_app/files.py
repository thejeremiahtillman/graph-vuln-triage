import os

BASE_DIR = "/srv/uploads"
STATIC_DIR = "/srv/static"


def read_user_file(filename):
    # TP3: no traversal check, `filename` arrives tainted from /download
    path = os.path.join(BASE_DIR, filename)
    with open(path, "r") as f:
        return f.read()


def list_static_files():
    # D2 decoy: dangerous-sounding but STATIC_DIR is a hardcoded constant,
    # no tainted value flows anywhere near this call.
    return os.listdir(STATIC_DIR)
