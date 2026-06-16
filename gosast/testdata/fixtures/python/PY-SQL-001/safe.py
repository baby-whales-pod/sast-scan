import sqlite3

def safe_query(conn, user_id):
    # Safe: parameterized query
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()
