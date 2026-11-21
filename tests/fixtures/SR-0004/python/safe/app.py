import requests

from flask import Flask, request

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    url = validate_outbound_url(request.args.get("url"))
    return requests.get(url).text
