import sqlite3

def test_db():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    
    print("Checking tables...")
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [row['name'] for row in cur.fetchall()]
    print(f"Tables found: {tables}")
    
    if 'bills' in tables:
        print("SUCCESS: 'bills' table exists.")
    else:
        print("FAILURE: 'bills' table missing.")
        
    print("\nChecking users...")
    cur.execute("SELECT name, role FROM users")
    for row in cur.fetchall():
        print(dict(row))
        
    conn.close()

if __name__ == "__main__":
    test_db()
