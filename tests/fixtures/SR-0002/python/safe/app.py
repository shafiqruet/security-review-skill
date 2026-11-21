import ipaddress
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    if not host:
        abort(400)
    address = ipaddress.ip_address(host)
    subprocess.run(["ping", "-c", "1", str(address)], check=True, shell=False)
    return "ok"
