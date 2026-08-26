import os


def run(cmd):
    # TP4 sink: three function hops from the tainted /report route param.
    return os.system(cmd)
