from executor import run


def process(cmd):
    # Mid-chain hop for TP4 — just forwards to executor.run, three
    # user-defined functions away from the tainted source in app.py.
    return run(cmd)
