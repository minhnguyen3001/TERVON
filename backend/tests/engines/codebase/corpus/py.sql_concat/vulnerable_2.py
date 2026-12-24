# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
def delete_item(cursor, item_id):
    cursor.execute(f"DELETE FROM items WHERE id = {item_id}")
