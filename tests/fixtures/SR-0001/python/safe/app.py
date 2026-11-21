from flask import Flask, request

app = Flask(__name__)


@app.route("/orders")
def list_orders():
    connection = get_connection()
    cursor = connection.cursor()
    column = request.args.get("order_by")
    if column not in ("created_at", "total"):
        abort(400)
    cursor.execute("SELECT * FROM orders ORDER BY %s" % column, {"id": request_id})
    return cursor.fetchall()
