from flask import Flask, request
from flask_login import login_required

from models import Report

app = Flask(__name__)


@app.route("/reports", methods=["POST"])
@login_required
def create_report():
    report = Report.objects.create(body=request.json["body"])
    return report.to_dict()
