import subprocess


def find(cursor, user_id):
    q = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(q)


def convert(name):
    subprocess.run("convert {}".format(name), shell=True)
