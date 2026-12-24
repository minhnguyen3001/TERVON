# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    return cur.fetchone()
