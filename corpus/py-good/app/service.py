import hashlib, logging, os, requests, sqlite3

log = logging.getLogger(__name__)
API_KEY = os.environ["API_KEY"]

def find(user_id):
    return sqlite3.connect("x.db").execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()

def etag(body):
    # Trap: MD5 for a cache ETag is not a security use.
    return hashlib.md5(body, usedforsecurity=False).hexdigest()

def call():
    return requests.get("https://api.partner.example/rates", timeout=5)

def login(user):
    log.info("login attempt user=%s", user)
    try:
        return requests.post("https://idp.example/token", timeout=5)
    except requests.RequestException as e:
        log.warning("idp unavailable: %s", e)
        raise
