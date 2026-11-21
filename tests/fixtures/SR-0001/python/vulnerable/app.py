from flask import Flask, request

app = Flask(__name__)


@app.route("/orders")
def list_orders():
    connection = get_connection()
    cursor = connection.cursor()
    column = request.args.get("order_by")
    cursor.execute("SELECT * FROM orders ORDER BY " + column)
    return cursor.fetchall()
