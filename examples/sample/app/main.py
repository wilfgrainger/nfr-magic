import hashlib, logging, pickle, requests, sqlite3
from flask import Flask, request

app = Flask(__name__)
log = logging.getLogger(__name__)
DB_PASSWORD = "Sup3rS3cretPassw0rd!"
PAYMENTS_TABLE = "payments"  # DynamoDB table
LEDGER_DB = "ledger"

def get_account(account_id):
    conn = sqlite3.connect("bank.db")
    return conn.execute(f"SELECT * FROM accounts WHERE id = {account_id}").fetchall()

def hash_pin(pin):
    return hashlib.md5(pin.encode()).hexdigest()

@app.route("/login", methods=["POST"])
def login():
    log.info("login attempt user=%s password=%s", request.form["user"], request.form["password"])
    try:
        rates = requests.get("https://rates.example.com/latest")
    except Exception:
        pass
    return "ok"

@app.route("/import", methods=["POST"])
def imp():
    return str(pickle.loads(request.data))

if __name__ == "__main__":
    app.run(debug=True)
