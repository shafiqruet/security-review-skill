from flask import Flask, request

from models import Invoice

app = Flask(__name__)


@app.route("/invoices/<invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.objects.get(id=invoice_id)
    return invoice.to_dict()
