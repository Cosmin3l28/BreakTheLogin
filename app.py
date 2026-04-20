from flask import Flask, request, jsonify, render_template
import psycopg2
import jwt
import datetime
import base64

app = Flask(__name__)
# VULNERABILITATE 4.5: Cheie secretă slabă și predictibilă [cite: 14]
app.config['SECRET_KEY'] = 'secret-vulnerabil' 

# ==========================================
# CONFIGURARE BAZA DE DATE [cite: 24, 38, 40]
# ==========================================
def get_db_connection():
    conn = psycopg2.connect(
        host="localhost",
        database="authx_db",
        user="postgres",
        password="cosmin" # Parola ta confirmată
    )
    return conn

# ==========================================
# ADAOS: FUNCȚIE DE AUDIT LOGGING [cite: 32, 33, 37]
# ==========================================
def log_audit(user_id, action, resource, resource_id=None):
    conn = get_db_connection()
    cur = conn.cursor()
    ip_address = request.remote_addr 
    try:
        cur.execute(
            """
            INSERT INTO audit_logs (user_id, action, resource, resource_id, ip_address) 
            VALUES (%s, %s, %s, %s, %s)
            """,
            (user_id, action, resource, resource_id, ip_address)
        )
        conn.commit()
    except Exception as e:
        print(f"Eroare audit: {e}")
    finally:
        cur.close()
        conn.close()

# ==========================================
# RUTE PENTRU INTERFAȚĂ WEB (Paginile HTML) 
# ==========================================
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/register')
def register_page():
    return render_template('register.html')

@app.route('/dashboard')
def dashboard_page():
    return render_template('dashboard.html')

@app.route('/forgot-password')
def forgot_password_page():
    return render_template('forgot_password.html')

@app.route('/reset-password')
def reset_password_page():
    return render_template('reset_password.html')

# ==========================================
# ENDPOINT-URI API (INTENȚIONAT VULNERABILE)
# ==========================================

# --- API: ÎNREGISTRARE (VULNERABIL) [cite: 9, 11] ---
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    # VULNERABILITATE 4.1: Password Policy slab [cite: 11]
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # VULNERABILITATE 4.2: Stocare nesigură a parolelor [cite: 11]
        cur.execute(
            "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id",
            (email, password)
        )
        user_id = cur.fetchone()[0]
        conn.commit()
        
        # ADAOS: Logare acțiune audit [cite: 37]
        log_audit(user_id, 'REGISTER_SUCCESS', 'auth')
        
        return jsonify({"message": "Cont creat cu succes!"}), 201
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        return jsonify({"error": "Email-ul există deja în sistem!"}), 400
    except Exception as e:
        conn.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        cur.close()
        conn.close()

# --- API: LOGIN (VULNERABIL) [cite: 9, 14, 19] ---
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    print(f"--> [DEBUG] Tentativa login: Email: '{email}', Parola: '{password}'")

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, password_hash, role FROM users WHERE email = %s", (email,))
    user = cur.fetchone()
    cur.close()
    conn.close()

    # VULNERABILITATE 4.4: User Enumeration [cite: 14]
    if not user:
        log_audit(None, 'LOGIN_FAILED_USER_NOT_FOUND', 'auth')
        return jsonify({"error": "Acest email nu există în sistem."}), 404
        
    user_id, stored_password, role = user
    
    if password != stored_password:
        # VULNERABILITATE 4.3: Lipsă rate limiting (logăm doar eșecul) [cite: 14, 37]
        log_audit(user_id, 'LOGIN_FAILED_WRONG_PASSWORD', 'auth')
        return jsonify({"error": "Parolă greșită."}), 401
        
    # VULNERABILITATE 4.5: Token cu expirare prea lungă (1 an) [cite: 14]
    token = jwt.encode({
        'user_id': user_id,
        'role': role,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(days=365) 
    }, app.config['SECRET_KEY'], algorithm="HS256")

    log_audit(user_id, 'LOGIN_SUCCESS', 'auth')
    return jsonify({"message": "Autentificare reușită!", "token": token}), 200

# --- ADAOS: API TICKETS (PENTRU TESTARE AUTORIZARE/IDOR)  ---
@app.route('/api/tickets', methods=['GET'])
def get_tickets():
    # În V1, am putea simula o vulnerabilitate unde oricine vede orice ticket
    # sau implementăm baza pe care o vom ataca
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, title, description, status FROM tickets")
    tickets = cur.fetchall()
    cur.close()
    conn.close()
    
    ticket_list = []
    for t in tickets:
        ticket_list.append({"id": t[0], "title": t[1], "description": t[2], "status": t[3]})
    
    return jsonify(ticket_list)

# --- API: FORGOT PASSWORD (VULNERABIL) [cite: 9, 14, 19] ---
@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json()
    email = data.get('email')
    
    # VULNERABILITATE 4.6: Token predictibil (Base64) [cite: 14]
    token_vulnerabil = base64.b64encode(email.encode('utf-8')).decode('utf-8')
    
    log_audit(None, 'FORGOT_PASSWORD_REQUEST', 'auth', email)
    return jsonify({
        "message": "Daca emailul exista, vei primi un link.", 
        "token": token_vulnerabil
    }), 200

# --- API: RESET PASSWORD (VULNERABIL) [cite: 14, 19] ---
@app.route('/api/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    token = data.get('token')
    new_password = data.get('new_password')
    
    try:
        email = base64.b64decode(token.encode('utf-8')).decode('utf-8')
    except:
        return jsonify({"error": "Token invalid"}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET password_hash = %s WHERE email = %s", (new_password, email))
    conn.commit()
    cur.close()
    conn.close()
    
    log_audit(None, 'PASSWORD_RESET_SUCCESS', 'auth', email)
    return jsonify({"message": "Parola a fost resetata cu succes!"}), 200

if __name__ == '__main__':
    app.run(debug=True)