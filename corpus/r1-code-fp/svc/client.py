import requests
import yaml


def send(url, payload):
    return requests.post(url, json=payload.dict(), timeout=10)


def load(p):
    return yaml.load(open(p), Loader=yaml.SafeLoader)
