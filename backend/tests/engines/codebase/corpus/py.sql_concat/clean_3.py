# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def all_users(cur):
    cur.execute("SELECT id, name " + "FROM users ORDER BY id")
    return cur.fetchall()
