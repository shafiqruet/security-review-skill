import json

from flask import Flask, request

app = Flask(__name__)


@app.route("/load")
def load():
    blob = request.data
    return json.loads(blob)
