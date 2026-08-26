import re

from flask import Flask, request

from utils import run_ping, run_ping_safe, health_check
from db import search_products
from files import read_user_file, list_static_files
from service import process

app = Flask(__name__)

HOST_ALLOWLIST = re.compile(r"^[a-zA-Z0-9.]+$")


@app.route("/ping")
def ping():
    # TP1 source: request.args flows straight into run_ping() -> shell=True
    host = request.args.get("host")
    return str(run_ping(host))


@app.route("/safe-ping")
def safe_ping():
    # D1: same sink function, but validated against a strict allowlist first
    host = request.args.get("host")
    if not HOST_ALLOWLIST.match(host or ""):
        return "invalid host", 400
    return str(run_ping_safe(host))


@app.route("/search")
def search():
    # TP2 source: request.args flows into search_products() -> string-built SQL
    q = request.args.get("q")
    return str(search_products(q))


@app.route("/download")
def download():
    # TP3 source: request.args flows into read_user_file() -> path traversal
    filename = request.args.get("filename")
    return read_user_file(filename)


@app.route("/report")
def report():
    # TP4 source: request.args flows through service.process() -> executor.run() -> os.system()
    cmd = request.args.get("cmd")
    process(cmd)
    return "queued"


@app.route("/list-static")
def list_static():
    # D2: no source anywhere in this handler's call chain
    return str(list_static_files())


def cron_health_check():
    # D3: health_check() calls run_ping() with a hardcoded literal, no route involved
    return health_check()


if __name__ == "__main__":
    app.run()
