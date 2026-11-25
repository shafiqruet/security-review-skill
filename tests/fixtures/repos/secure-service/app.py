"""A deliberately clean service: the safe counterpart of vulnerable-service.

Every weakness class the shipped rule pack detects is absent here. The
benchmark corpus labels this repository with zero findings, so a rule that
fires on it is measured as a false positive (§12.10).
"""

import os
import sqlite3

from flask import Flask, jsonify, request
from markupsafe import escape

app = Flask(__name__)


def _connect() -> sqlite3.Connection:
    database = os.environ.get("ORDERS_DB", "orders.db")
    connection = sqlite3.connect(database)
    return connection


@app.route("/orders/<int:order_id>")
def get_order(order_id: int):
    connection = _connect()
    row = connection.execute(
        "SELECT id, status, total FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    connection.close()
    if row is None:
        return jsonify(error="order not found"), 404
    return jsonify(id=row[0], status=row[1], total=row[2])


@app.route("/health")
def health():
    return jsonify(status="ok", revision=escape(os.environ.get("GIT_SHA", "dev")))
