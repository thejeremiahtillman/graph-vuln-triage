import sqlite3


def get_connection():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE products (id INTEGER, name TEXT)")
    return conn


def search_products(term):
    conn = get_connection()
    # TP2: string-built query, `term` arrives tainted from the /search route
    query = "SELECT * FROM products WHERE name = '" + term + "'"
    cursor = conn.execute(query)
    return cursor.fetchall()
