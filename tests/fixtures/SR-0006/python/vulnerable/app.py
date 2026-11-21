from flask import Flask, request

from models import Report

app = Flask(__name__)


@app.route("/reports", methods=["POST"])
def create_report():
    report = Report.objects.create(body=request.json["body"])
    return report.to_dict()
