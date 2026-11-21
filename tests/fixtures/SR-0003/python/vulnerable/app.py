from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/search")
def search():
    term = request.args.get("q")
    return render_template_string("<p>You searched for " + term + "</p>")
