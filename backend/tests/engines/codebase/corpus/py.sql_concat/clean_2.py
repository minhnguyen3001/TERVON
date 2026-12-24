# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def find_pair(cur, a, b):
    cur.execute("SELECT * FROM t WHERE a = ? AND b = ?", (a, b))
    return cur.fetchall()
