# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def find_user(cur, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query)
    return cur.fetchone()
