# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def get_order(conn, uid):
    return conn.execute("SELECT * FROM orders WHERE user_id = {}".format(uid)).fetchall()
