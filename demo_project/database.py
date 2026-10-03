# demo_project/database.py

def query_user(user_id, cursor):
    # Flaw: SQL Injection via string concatenation
    sql = "SELECT * FROM users WHERE id=" + user_id
    cursor.execute(sql)
