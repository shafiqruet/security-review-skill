from flask import Flask, request
from flask_login import current_user

from models import Invoice

app = Flask(__name__)


@app.route("/invoices/<invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.objects.get(id=invoice_id, owner_id=current_user.id)
    return invoice.to_dict()
