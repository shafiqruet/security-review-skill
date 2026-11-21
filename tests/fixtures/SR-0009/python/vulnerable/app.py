from flask import Flask, request

app = Flask(__name__)


@app.route("/download")
def download():
    name = request.args.get("name")
    with open("/srv/files/" + name, "rb") as handle:
        return handle.read()
