from flask import Flask, request

app = Flask(__name__)


@app.route("/download")
def download():
    name = request.args.get("name")
    path = secure_path("/srv/files", name)
    with open(path, "rb") as handle:
        return handle.read()
