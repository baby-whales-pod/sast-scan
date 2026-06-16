import sqlite3

def vulnerable_query(conn, user_id):
    # VULN: f-string used in execute — SQL injection
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchall()
