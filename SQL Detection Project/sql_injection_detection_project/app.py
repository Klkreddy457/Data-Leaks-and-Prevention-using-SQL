from flask import Flask, render_template, request, jsonify, redirect, url_for, session
import sqlite3
import hashlib
import os
import sys
import re
from datetime import datetime

# Add ml_model to path
sys.path.append('ml_model')

# Import ML detection module
try:
    from ml_model.detect import detect_sql_injection, get_detection_details
    ML_ENABLED = True
    print("🤖 ML SQL Injection Detection: ENABLED")
except ImportError as e:
    print(f"⚠️  ML module import failed: {e}")
    ML_ENABLED = False
    print("🔧 ML SQL Injection Detection: DISABLED - Using fallback detection")

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'change_this_in_production')

def hash_password(password):
    """Hash password using SHA-256"""
    return hashlib.sha256(password.encode()).hexdigest()

def get_db_connection():
    """Get database connection"""
    try:
        conn = sqlite3.connect('database.db')
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as e:
        print(f"Database connection error: {e}")
        return None

def log_security_event(event_type, username, details):
    """Log security events to database and notify admin on malicious detection"""
    try:
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO security_logs (event_type, username, details)
                VALUES (?, ?, ?)
            ''', (event_type, username, details))
            conn.commit()
            
            # Notify admin if event is malicious detection
            if event_type == 'MALICIOUS_DETECTION':
                # Fetch admin emails or usernames to notify
                cursor.execute("SELECT username FROM users WHERE is_admin=1")
                admins = cursor.fetchall()
                admin_usernames = [admin[0] for admin in admins]
                # For now, just print notification to console (can be extended to email or UI alerts)
                print(f"⚠️ ALERT: Malicious activity detected by user '{username}'. Notifying admins: {admin_usernames}")
            
            conn.close()
    except Exception as e:
        print(f"Security logging error: {e}")

def fallback_injection_detection(input_text):
    """Fallback SQL injection detection if ML model fails"""
    if not input_text:
        return False
    
    # Common SQL injection patterns
    injection_patterns = [
        r"'\s*or\s*'1'\s*=\s*'1",
        r"'\s*or\s*1\s*=\s*1",
        r"admin'\s*--",
        r"'\s*union\s+select",
        r"';\s*drop\s+table",
        r"'\s*or\s*'a'\s*=\s*'a",
        r"'\s*or\s*'.*?'\s*=\s*'.*?",
        r"--\s*$",
        r"/\*.*?\*/",
        r";\s*(drop|delete|insert|update)"
    ]
    
    input_lower = input_text.lower()
    for pattern in injection_patterns:
        if re.search(pattern, input_lower, re.IGNORECASE):
            return True
    
    return False

@app.route('/')
def index():
    """Main login page"""
    # Check if any admin exists
    try:
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM users WHERE is_admin = 1')
            admin_count = cursor.fetchone()[0]
            conn.close()
            show_admin_setup = admin_count == 0
        else:
            show_admin_setup = False
    except Exception as e:
        print(f"Error checking admin count: {e}")
        show_admin_setup = False

    return render_template('index.html', show_admin_setup=show_admin_setup)

@app.route('/signup')
def signup():
    """Signup page"""
    return render_template('signup.html')

@app.route('/login', methods=['POST'])
def login():
    """Handle login with SQL injection detection"""
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    
    # Basic input validation
    if not username or not password:
        return jsonify({
            'status': 'error',
            'message': 'Please enter both username and password'
        })
    
    print(f"\n🔍 Login attempt - Username: {username}")
    
    # SQL Injection Detection
    username_malicious = False
    password_malicious = False
    detection_details = ""
    
    if ML_ENABLED:
        try:
            # Check username for SQL injection using ML
            username_malicious = detect_sql_injection(username)
            if username_malicious:
                username_details = get_detection_details(username)
                detection_details = f"ML detected malicious pattern in username (Confidence: {username_details.get('confidence', 0.95):.2f})"

            # Check password for SQL injection using ML (always check both)
            password_malicious = detect_sql_injection(password)
            if password_malicious:
                password_details = get_detection_details(password)
                if username_malicious:
                    detection_details += f" | ML detected malicious pattern in password (Confidence: {password_details.get('confidence', 0.95):.2f})"
                else:
                    detection_details = f"ML detected malicious pattern in password (Confidence: {password_details.get('confidence', 0.95):.2f})"
        
        except Exception as e:
            print(f"ML detection error: {e}, falling back to pattern matching")
            username_malicious = fallback_injection_detection(username)
            password_malicious = fallback_injection_detection(password)
            if username_malicious or password_malicious:
                detection_details = "Pattern-based detection identified potential SQL injection"
    else:
        # Use fallback detection
        username_malicious = fallback_injection_detection(username)
        password_malicious = fallback_injection_detection(password)
        if username_malicious or password_malicious:
            detection_details = "Pattern-based detection identified potential SQL injection"
    
    # If SQL injection detected, block the attempt
    if username_malicious or password_malicious:
        print(f"🚨 SQL INJECTION DETECTED! Details: {detection_details}")
        
        # Log security event
        log_security_event(
            'SQL_INJECTION_BLOCKED', 
            username, 
            f"Blocked injection attempt. {detection_details}"
        )
        
        # Notify admin about the attack
        try:
            conn = get_db_connection()
            if conn:
                cursor = conn.cursor()
                # Insert a security log event for admin notification
                cursor.execute('''
                    INSERT INTO security_logs (event_type, username, details)
                    VALUES (?, ?, ?)
                ''', ('ADMIN_NOTIFICATION', 'admin', f"SQL Injection attack blocked from user: {username}. Details: {detection_details}"))
                conn.commit()
                conn.close()
        except Exception as e:
            print(f"Error notifying admin: {e}")
        
        return jsonify({
            'status': 'blocked',
            'message': '🛡️ SQL Injection Detected - Access Denied',
            'details': detection_details,
            'type': 'sql_injection'
        })
    
    # If no SQL injection detected, proceed with authentication
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({
                'status': 'error',
                'message': 'Database connection failed'
            })
        
        cursor = conn.cursor()
        hashed_password = hash_password(password)
        
        # Safe parameterized query (protected from SQL injection)
        cursor.execute('''
            SELECT id, username, is_admin, status FROM users
            WHERE username = ? AND password = ?
        ''', (username, hashed_password))

        user = cursor.fetchone()
        conn.close()

        if user:
            # Check if user account is approved
            if user['status'] == 'pending':
                print(f"❌ Login failed for user: {username} - Account pending approval")

                # Log failed login attempt
                log_security_event('LOGIN_FAILED', username, 'Account pending admin approval')

                return jsonify({
                    'status': 'error',
                    'message': '❌ Your account is pending admin approval. Please wait for approval before logging in.'
                })
            elif user['status'] == 'denied':
                print(f"❌ Login failed for user: {username} - Account denied")

                # Log failed login attempt
                log_security_event('LOGIN_FAILED', username, 'Account access denied by admin')

                return jsonify({
                    'status': 'error',
                    'message': '❌ Your account access has been denied by an administrator.'
                })
            else:
                # Successful login
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['is_admin'] = bool(user['is_admin'])

                print(f"✅ Login successful for user: {username}")

                # Log successful login
                log_security_event('LOGIN_SUCCESS', username, 'User authenticated successfully')

                return jsonify({
                    'status': 'success',
                    'message': '🎉 Login successful! Redirecting to database console...',
                    'redirect': url_for('database_console'),
                    'username': username
                })
        else:
            # Invalid credentials
            print(f"❌ Login failed for user: {username} - Invalid credentials")

            # Log failed login attempt
            log_security_event('LOGIN_FAILED', username, 'Invalid credentials provided')

            return jsonify({
                'status': 'error',
                'message': '❌ Invalid username or password'
            })
    
    except sqlite3.Error as e:
        print(f"Database error during login: {e}")
        return jsonify({
            'status': 'error',
            'message': 'Database error occurred'
        })
    except Exception as e:
        print(f"Unexpected error during login: {e}")
        return jsonify({
            'status': 'error',
            'message': 'An unexpected error occurred'
        })

@app.route('/database_console')
def database_console():
    """Database console interface - only accessible after login"""
    if 'username' not in session:
        return redirect(url_for('index'))
    
    return render_template('database_console.html', 
                         username=session['username'],
                         is_admin=session.get('is_admin', False))

@app.route('/execute_sql', methods=['POST'])
def execute_sql():
    """Execute SQL commands from console with role-based access control"""
    if 'username' not in session:
        return jsonify({'status': 'error', 'message': 'Not authenticated'})

    sql_command = request.form.get('sql_command', '').strip()

    if not sql_command:
        return jsonify({'status': 'error', 'message': 'Empty command'})

    print(f"\n💻 SQL Command from {session['username']}: {sql_command}")

    # Get user role
    is_admin = session.get('is_admin', False)

    # Apply data access controls based on user role
    if not is_admin:
        # Regular user restrictions
        if not is_query_allowed_for_regular_user(sql_command):
            log_security_event('ACCESS_DENIED', session['username'],
                            f"Blocked restricted query: {sql_command[:100]}")
            return jsonify({
                'status': 'error',
                'message': '❌ Access Denied: Regular users cannot access sensitive data or perform administrative operations.'
            })

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Execute the SQL command
        cursor.execute(sql_command)

        # Check if it's a SELECT query
        if sql_command.upper().strip().startswith('SELECT'):
            results = cursor.fetchall()
            columns = [description[0] for description in cursor.description] if cursor.description else []

            # Apply data filtering for regular users
            if not is_admin:
                results, columns = filter_results_for_regular_user(results, columns, sql_command)

            # Convert results to list of dictionaries
            results_list = []
            if results:
                for row in results:
                    results_list.append(dict(zip(columns, row)))

            conn.close()

            # Log query execution
            log_security_event('SQL_QUERY', session['username'], f"SELECT query executed: {sql_command[:100]}")

            return jsonify({
                'status': 'success',
                'message': f'✅ Query executed successfully. {len(results_list)} rows returned.',
                'results': results_list,
                'columns': columns,
                'query_type': 'SELECT'
            })
        else:
            # For INSERT, UPDATE, DELETE, CREATE, etc.
            conn.commit()
            affected_rows = cursor.rowcount
            conn.close()

            # Log data modification
            log_security_event('SQL_MODIFY', session['username'], f"Data modification executed: {sql_command[:100]}")

            return jsonify({
                'status': 'success',
                'message': f'✅ Command executed successfully. {affected_rows} rows affected.',
                'results': [],
                'columns': [],
                'query_type': 'MODIFY'
            })

    except sqlite3.Error as e:
        error_msg = str(e)
        print(f"SQL Error: {error_msg}")

        # Log SQL error
        log_security_event('SQL_ERROR', session['username'], f"SQL Error: {error_msg}")

        return jsonify({
            'status': 'error',
            'message': f'❌ SQL Error: {error_msg}'
        })
    except Exception as e:
        error_msg = str(e)
        print(f"Unexpected error: {error_msg}")
        return jsonify({
            'status': 'error',
            'message': f'❌ Error: {error_msg}'
        })

def is_query_allowed_for_regular_user(sql_command):
    """Check if a query is allowed for regular users"""
    command_upper = sql_command.upper().strip()

    # Block dangerous operations
    blocked_operations = [
        'DROP', 'DELETE', 'UPDATE', 'INSERT', 'ALTER', 'CREATE', 'TRUNCATE'
    ]

    for operation in blocked_operations:
        if command_upper.startswith(operation):
            return False

    # Allow only SELECT queries for regular users
    if not command_upper.startswith('SELECT'):
        return False

    # Block access to sensitive tables
    sensitive_tables = ['users', 'security_logs', 'admin_permission_requests']
    command_lower = sql_command.lower()

    for table in sensitive_tables:
        if table in command_lower:
            return False

    return True

def filter_results_for_regular_user(results, columns, sql_command):
    """Filter results to remove sensitive data for regular users"""
    # For now, just return the results as-is since we're already blocking sensitive table access
    # This function can be extended for more granular filtering if needed
    return results, columns

@app.route('/create_user', methods=['POST'])
def create_user():
    """Create new user with role-based permissions"""
    new_username = request.form.get('username', '').strip()
    new_password = request.form.get('password', '').strip()
    user_type = request.form.get('user_type', 'regular').strip()
    is_admin = request.form.get('is_admin') == 'on'
    request_admin_value = request.form.get('request_admin')
    request_admin = request_admin_value in ['on', 'true']

    if not new_username or not new_password:
        return jsonify({'status': 'error', 'message': 'Username and password required'})

    # Check for SQL injection in user creation
    if ML_ENABLED:
        if detect_sql_injection(new_username) or detect_sql_injection(new_password):
            return jsonify({
                'status': 'blocked',
                'message': '🛡️ SQL Injection detected in user creation data'
            })
    elif fallback_injection_detection(new_username) or fallback_injection_detection(new_password):
        return jsonify({
            'status': 'blocked',
            'message': '🛡️ Suspicious pattern detected in user creation data'
        })

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()
        hashed_password = hash_password(new_password)

        # Check if user is authenticated (admin creating users)
        is_authenticated = 'username' in session
        current_user_is_admin = session.get('is_admin', False) if is_authenticated else False

        if is_authenticated and current_user_is_admin:
            # Admin creating users - direct creation
            if is_admin:
                # Admin creating another admin
                cursor.execute('''
                    INSERT INTO users (username, password, is_admin, status)
                    VALUES (?, ?, 1, 'approved')
                ''', (new_username, hashed_password))

                # Log admin creation
                log_security_event('ADMIN_CREATED', session['username'], f"Created admin user: {new_username}")

                conn.commit()
                conn.close()

                return jsonify({
                    'status': 'success',
                    'message': f'✅ Admin user "{new_username}" created successfully!'
                })
            else:
                # Admin creating regular user - direct approval, no admin permission request needed
                cursor.execute('''
                    INSERT INTO users (username, password, is_admin, status)
                    VALUES (?, ?, 0, 'approved')
                ''', (new_username, hashed_password))

                # Log user creation
                log_security_event('USER_CREATED', session['username'], f"Created regular user: {new_username}")

                conn.commit()
                conn.close()

                return jsonify({
                    'status': 'success',
                    'message': f'✅ Regular user "{new_username}" created successfully!'
                })
        else:
            # Regular user or public signup requesting user creation
            if request_admin:
                # Regular user requesting admin permission - create admin permission request
                # Check if username already exists
                cursor.execute('SELECT id FROM users WHERE username = ?', (new_username,))
                existing_user = cursor.fetchone()

                if existing_user:
                    conn.close()
                    return jsonify({
                        'status': 'error',
                        'message': '❌ Username already exists. Please choose a different username.'
                    })

                # Create admin permission request
                cursor.execute('''
                    INSERT INTO admin_permission_requests (username, password)
                    VALUES (?, ?)
                ''', (new_username, hashed_password))

                conn.commit()
                conn.close()

                # Log admin permission request
                requester = session.get('username', 'PUBLIC_SIGNUP')
                log_security_event('ADMIN_PERMISSION_REQUESTED', requester, f"Admin permission requested for user: {new_username}")

                return jsonify({
                    'status': 'success',
                    'message': f'✅ Admin permission request submitted for "{new_username}"! An administrator will review your request. You will be notified once approved.'
                })
            else:
                # Regular user creation request - pending approval
                cursor.execute('''
                    INSERT INTO users (username, password, is_admin, status)
                    VALUES (?, ?, ?, ?)
                ''', (new_username, hashed_password, 0, 'pending'))

                conn.commit()
                conn.close()

                # Log user creation request
                requester = session.get('username', 'PUBLIC_SIGNUP')
                log_security_event('USER_CREATED', requester, f"Created pending user: {new_username}")

                return jsonify({
                    'status': 'success',
                    'message': f'✅ User creation request submitted! Your account is pending admin approval. You will be able to log in once approved.'
                })

    except sqlite3.IntegrityError:
        return jsonify({'status': 'error', 'message': 'Username already exists'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error creating user: {str(e)}'})

@app.route('/get_security_logs')
def get_security_logs():
    """Get recent security events"""
    if 'username' not in session:
        return jsonify({'status': 'error', 'message': 'Not authenticated'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()
        cursor.execute('''
            SELECT event_type, username, details, timestamp
            FROM security_logs
            ORDER BY timestamp DESC
            LIMIT 50
        ''')

        logs = cursor.fetchall()
        conn.close()

        logs_list = []
        for log in logs:
            logs_list.append({
                'event_type': log['event_type'],
                'username': log['username'],
                'details': log['details'],
                'timestamp': log['timestamp']
            })

        return jsonify({
            'status': 'success',
            'logs': logs_list
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error fetching logs: {str(e)}'})

@app.route('/get_admin_alerts')
def get_admin_alerts():
    """Get recent admin alerts and notifications"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()
        # Get recent security alerts that admins should be notified about
        cursor.execute('''
            SELECT event_type, username, details, timestamp
            FROM security_logs
            WHERE event_type IN ('SQL_INJECTION_BLOCKED', 'ADMIN_NOTIFICATION', 'MALICIOUS_DETECTION')
            ORDER BY timestamp DESC
            LIMIT 20
        ''')

        alerts = cursor.fetchall()
        conn.close()

        alerts_list = []
        for alert in alerts:
            alerts_list.append({
                'event_type': alert['event_type'],
                'username': alert['username'],
                'details': alert['details'],
                'timestamp': alert['timestamp']
            })

        return jsonify({
            'status': 'success',
            'alerts': alerts_list
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error fetching alerts: {str(e)}'})

@app.route('/admin_dashboard')
def admin_dashboard():
    """Admin dashboard for managing user approvals and permission requests"""
    if 'username' not in session or not session.get('is_admin', False):
        return redirect(url_for('index'))

    try:
        conn = get_db_connection()
        if not conn:
            return "Database connection failed", 500

        cursor = conn.cursor()

        # Get pending user approvals
        cursor.execute('''
            SELECT id, username, created_at as requested_at, 'user_approval' as request_type
            FROM users
            WHERE status = 'pending'
            ORDER BY created_at DESC
        ''')

        user_approvals = cursor.fetchall()

        # Get pending admin permission requests
        cursor.execute('''
            SELECT id, username, requested_at, 'admin_permission' as request_type
            FROM admin_permission_requests
            WHERE status = 'pending'
            ORDER BY requested_at DESC
        ''')

        admin_requests = cursor.fetchall()

        conn.close()

        # Combine both types of requests
        all_requests = []
        for approval in user_approvals:
            all_requests.append({
                'id': approval['id'],
                'username': approval['username'],
                'requested_at': approval['requested_at'],
                'request_type': approval['request_type']
            })

        for request in admin_requests:
            all_requests.append({
                'id': request['id'],
                'username': request['username'],
                'requested_at': request['requested_at'],
                'request_type': request['request_type']
            })

        return render_template('admin_dashboard.html',
                             username=session['username'],
                             requests=all_requests)

    except Exception as e:
        return f"Error loading dashboard: {str(e)}", 500

@app.route('/approve_request/<int:request_id>', methods=['POST'])
def approve_request(request_id):
    """Approve admin permission request"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Get the request details
        cursor.execute('''
            SELECT username, password FROM admin_permission_requests
            WHERE id = ? AND status = 'pending'
        ''', (request_id,))

        request_data = cursor.fetchone()

        if not request_data:
            conn.close()
            return jsonify({'status': 'error', 'message': 'Request not found or already processed'})

        username = request_data['username']
        password = request_data['password']

        # Check if user account already exists
        cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
        existing_user = cursor.fetchone()

        if existing_user:
            # User exists, update to admin
            cursor.execute('''
                UPDATE users SET is_admin = 1 WHERE username = ?
            ''', (username,))
        else:
            # User doesn't exist, create new admin user
            cursor.execute('''
                INSERT INTO users (username, password, is_admin, status)
                VALUES (?, ?, 1, 'approved')
            ''', (username, password))

        # Update request status
        cursor.execute('''
            UPDATE admin_permission_requests
            SET status = 'approved', reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (session['username'], request_id))

        conn.commit()
        conn.close()

        # Log approval
        log_security_event('ADMIN_PERMISSION_APPROVED', session['username'],
                          f"Approved admin permission for user: {username}")

        return jsonify({
            'status': 'success',
            'message': f'✅ Admin permission approved for {username}'
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error approving request: {str(e)}'})

@app.route('/deny_request/<int:request_id>', methods=['POST'])
def deny_request(request_id):
    """Deny admin permission request"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Get the request details
        cursor.execute('''
            SELECT username FROM admin_permission_requests
            WHERE id = ? AND status = 'pending'
        ''', (request_id,))

        request_data = cursor.fetchone()

        if not request_data:
            conn.close()
            return jsonify({'status': 'error', 'message': 'Request not found or already processed'})

        username = request_data['username']

        # Update request status
        cursor.execute('''
            UPDATE admin_permission_requests
            SET status = 'denied', reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (session['username'], request_id))

        conn.commit()
        conn.close()

        # Log denial
        log_security_event('ADMIN_PERMISSION_DENIED', session['username'],
                          f"Denied admin permission for user: {username}")

        return jsonify({
            'status': 'success',
            'message': f'❌ Admin permission denied for {username}'
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error denying request: {str(e)}'})

@app.route('/approve_user/<int:user_id>', methods=['POST'])
def approve_user(user_id):
    """Approve user account"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Get the user details
        cursor.execute('''
            SELECT username FROM users
            WHERE id = ? AND status = 'pending'
        ''', (user_id,))

        user_data = cursor.fetchone()

        if not user_data:
            conn.close()
            return jsonify({'status': 'error', 'message': 'User not found or already processed'})

        username = user_data['username']

        # Update user status to approved
        cursor.execute('''
            UPDATE users SET status = 'approved' WHERE id = ?
        ''', (user_id,))

        conn.commit()
        conn.close()

        # Log approval
        log_security_event('USER_APPROVED', session['username'],
                          f"Approved user account for: {username}")

        return jsonify({
            'status': 'success',
            'message': f'✅ User account approved for {username}'
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error approving user: {str(e)}'})

@app.route('/deny_user/<int:user_id>', methods=['POST'])
def deny_user(user_id):
    """Deny user account"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Get the user details
        cursor.execute('''
            SELECT username FROM users
            WHERE id = ? AND status = 'pending'
        ''', (user_id,))

        user_data = cursor.fetchone()

        if not user_data:
            conn.close()
            return jsonify({'status': 'error', 'message': 'User not found or already processed'})

        username = user_data['username']

        # Update user status to denied
        cursor.execute('''
            UPDATE users SET status = 'denied' WHERE id = ?
        ''', (user_id,))

        conn.commit()
        conn.close()

        # Log denial
        log_security_event('USER_DENIED', session['username'],
                          f"Denied user account for: {username}")

        return jsonify({
            'status': 'success',
            'message': f'❌ User account denied for {username}'
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error denying user: {str(e)}'})

@app.route('/delete_user', methods=['POST'])
def delete_user():
    """Delete user account (admin only)"""
    if 'username' not in session or not session.get('is_admin', False):
        return jsonify({'status': 'error', 'message': 'Admin access required'})

    username_to_delete = request.form.get('username', '').strip()

    if not username_to_delete:
        return jsonify({'status': 'error', 'message': 'Username is required'})

    # Prevent admin from deleting themselves
    if username_to_delete == session['username']:
        return jsonify({'status': 'error', 'message': 'Cannot delete your own account'})

    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'status': 'error', 'message': 'Database connection failed'})

        cursor = conn.cursor()

        # Check if user exists
        cursor.execute('''
            SELECT id, username, is_admin FROM users
            WHERE username = ?
        ''', (username_to_delete,))

        user_data = cursor.fetchone()

        if not user_data:
            conn.close()
            return jsonify({'status': 'error', 'message': f'User "{username_to_delete}" not found'})

        # Prevent deleting other admins (optional security measure)
        if user_data['is_admin'] == 1 or user_data['is_admin'] == True:
            # Prevent deleting admin users
            conn.close()
            return jsonify({'status': 'error', 'message': 'Cannot delete admin users'})

        # Delete the user
        cursor.execute('''
            DELETE FROM users WHERE username = ?
        ''', (username_to_delete,))

        conn.commit()
        conn.close()

        # Log user deletion
        log_security_event('USER_DELETED', session['username'],
                          f"Deleted user account: {username_to_delete}")

        return jsonify({
            'status': 'success',
            'message': f'✅ User "{username_to_delete}" has been successfully deleted'
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Error deleting user: {str(e)}'})

@app.route('/logout')
def logout():
    """Logout user"""
    username = session.get('username', 'Unknown')
    session.clear()

    # Log logout
    log_security_event('LOGOUT', username, 'User logged out')

    return redirect(url_for('index'))

@app.route('/create_first_admin', methods=['GET', 'POST'])
def create_first_admin():
    """Create the first admin user if no admin exists"""
    # Check if any admin already exists
    try:
        conn = get_db_connection()
        if not conn:
            return "Database connection failed", 500

        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM users WHERE is_admin = 1')
        admin_count = cursor.fetchone()[0]
        conn.close()

        if admin_count > 0:
            return "Admin user already exists. Access denied.", 403

    except Exception as e:
        return f"Database error: {str(e)}", 500

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        confirm_password = request.form.get('confirm_password', '').strip()

        if not username or not password:
            return render_template('create_admin.html', error='Username and password are required')

        if password != confirm_password:
            return render_template('create_admin.html', error='Passwords do not match')

        # Check for SQL injection in admin creation
        if ML_ENABLED:
            if detect_sql_injection(username) or detect_sql_injection(password):
                return render_template('create_admin.html', error='🛡️ SQL Injection detected in admin creation data')
        elif fallback_injection_detection(username) or fallback_injection_detection(password):
            return render_template('create_admin.html', error='🛡️ Suspicious pattern detected in admin creation data')

        try:
            conn = get_db_connection()
            if not conn:
                return render_template('create_admin.html', error='Database connection failed')

            cursor = conn.cursor()
            hashed_password = hash_password(password)

            cursor.execute('''
                INSERT INTO users (username, password, is_admin, status)
                VALUES (?, ?, 1, 'approved')
            ''', (username, hashed_password))

            conn.commit()
            conn.close()

            # Log admin creation
            log_security_event('FIRST_ADMIN_CREATED', username, 'First admin user created via setup route')

            return render_template('create_admin.html', success=f'✅ Admin user "{username}" created successfully! You can now log in.')

        except sqlite3.IntegrityError:
            return render_template('create_admin.html', error='Username already exists')
        except Exception as e:
            return render_template('create_admin.html', error=f'Error creating admin: {str(e)}')

    return render_template('create_admin.html')

# Initialize ML model on startup
def initialize_ml_model():
    """Initialize the ML model on application startup"""
    if not os.path.exists('ml_model'):
        os.makedirs('ml_model')
    
    try:
        # Try to import and initialize the ML model
        from ml_model.detect import detector
        detector.load_model()
        print("🤖 ML model initialized successfully!")
    except Exception as e:
        print(f"⚠️  ML model initialization failed: {e}")

# Run initialization before first request

def startup_init():
    """Initialize application on startup"""
    print("\n" + "="*60)
    print("🚀 SQL Injection Detection System - Starting Up")
    print("="*60)
    
    # Check if database exists
    if not os.path.exists('database.db'):
        print("❌ Database not found! Please run init_database.py first.")
        return
    
    # Initialize ML model
    initialize_ml_model()
    
    print("✅ Application startup complete!")
    print("📝 Access the application at: http://localhost:5000")
    print("="*60)

if __name__ == '__main__':
    print("\n🔐 B.Tech Project: SQL Injection Detection System")
    print("📚 Demonstrating ML-powered data leak prevention")

    # Check prerequisites
    if not os.path.exists('database.db'):
        print("\n❌ Database not found!")
        print("👉 Please run 'python init_database.py' first to set up the database.")
        exit(1)

    # Initialize ML model
    initialize_ml_model()

    # Run Flask app
    print("\n🌐 Starting Flask server...")
    print("🔗 Open http://localhost:5000 in your browser")
    print("\n⚠️  No default admin user created. Use /create_first_admin to create the first admin.")

    app.run(debug=True, host='0.0.0.0', port=5000)
