import sqlite3
import hashlib
import os

def hash_password(password):
    """Hash password using SHA-256"""
    return hashlib.sha256(password.encode()).hexdigest()

def init_database():
    """Initialize the SQLite database with tables and initial users"""
    
    # Remove existing database if it exists (for fresh start)
    if os.path.exists('database.db'):
        os.remove('database.db')
        print("Existing database removed.")
    
    # Create new database connection
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    print("Creating database tables...")
    
    # Create users table
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            status TEXT DEFAULT 'approved',  -- approved, pending, denied
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create sample data table for demonstration
    cursor.execute('''
        CREATE TABLE employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT,
            department TEXT,
            salary REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create audit log table for security monitoring
    cursor.execute('''
        CREATE TABLE security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            username TEXT,
            details TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Create admin permission requests table
    cursor.execute('''
        CREATE TABLE admin_permission_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'pending',  -- pending, approved, denied
            reviewed_by TEXT,
            reviewed_at TIMESTAMP
        )
    ''')
    
    print("Tables created successfully!")
    
    # Commit changes
    conn.commit()

    print("\nDatabase initialized successfully!")
    print("\n=== Initial Users Created ===")
    
    # Create default users for demonstration
    print("Creating default users for demonstration...")
    
    # Default Admin User
    admin_password = "admin123"
    hashed_admin_password = hash_password(admin_password)
    cursor.execute('''
        INSERT INTO users (username, password, is_admin, status)
        VALUES (?, ?, 1, 'approved')
    ''', ("admin", hashed_admin_password))
    
    # Default Regular Users
    users_data = []

    conn.commit()

    print("Default admin user created successfully!")
    print("\n=== Default User Credentials (Visible for Demo) ===")
    print("Admin User:")
    print("  Username: admin")
    print("  Password: admin123")
    
    # Display users table
    cursor.execute('SELECT id, username, is_admin, status FROM users')
    users = cursor.fetchall()
    
    print("\n=== Users in Database ===")
    for user in users:
        role = "Admin" if user[2] else "User"
        status = user[3]
        print(f"ID: {user[0]} | Username: {user[1]} | Role: {role} | Status: {status}")
    
    conn.close()
    print("\nDatabase setup complete! You can now run the Flask application.")

def verify_database():
    """Verify database contents"""
    if not os.path.exists('database.db'):
        print("Database does not exist. Run init_database() first.")
        return
    
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    # Check tables
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = cursor.fetchall()
    print("Tables in database:", [table[0] for table in tables])
    
    # Check users count
    cursor.execute("SELECT COUNT(*) FROM users")
    user_count = cursor.fetchone()[0]
    print(f"Total users: {user_count}")
    
    # Check employees count
    cursor.execute("SELECT COUNT(*) FROM employees")
    emp_count = cursor.fetchone()[0]
    print(f"Total employees: {emp_count}")
    
    conn.close()

if __name__ == "__main__":
    print("=== SQL Injection Detection Project - Database Setup ===")
    print("This script will create the SQLite database with initial data.")
    
    confirm = input("\nProceed with database initialization? (y/N): ")
    if confirm.lower() in ['y', 'yes']:
        init_database()
        print("\n" + "="*50)
        verify_database()
    else:
        print("Database initialization cancelled.")