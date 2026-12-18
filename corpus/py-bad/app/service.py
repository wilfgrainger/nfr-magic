import hashlib, logging, pickle, requests, sqlite3
from Crypto.Cipher import AES

log = logging.getLogger(__name__)
API_KEY = "sk9Fq2LxV7pR4tYw8ZbN"

def find(user_id):
    return sqlite3.connect("x.db").execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()

def load(blob):
    return pickle.loads(blob)

def call():
    return requests.get("https://api.partner.example/rates")

def enc(key):
    return AES.new(key, AES.MODE_ECB)

def login(user, password):
    log.info("login %s password=%s", user, password)
    try:
        return requests.post("https://idp.example/token", timeout=5)
    except Exception:
        pass

def check():
    return requests.get("https://internal/health", verify=False, timeout=3)
