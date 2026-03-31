"""
MEDIVANCE - Hospital Management System
Flask Backend with SQLite Database
Full-featured: Password Hashing, Prescriptions, Patient Profiles, Ratings,
               Reschedule, Doctor Availability, Analytics, Dark Mode, Search & More
"""

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, send_from_directory, jsonify)
import sqlite3
import os
import time
import json
from functools import wraps
from datetime import date, datetime, timedelta
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'medivance_secret_key_2026'

# ─── File Upload Config ───────────────────────────────────────────
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'uploads')
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(filename):
    """Check if the file extension is allowed."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ─── Database Helper ───────────────────────────────────────────────
def get_db():
    """Get a database connection with row factory."""
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

# ─── Database Initialization ──────────────────────────────────────
def init_db():
    """Create all tables and seed default admin if not exists."""
    conn = get_db()
    cur = conn.cursor()

    # Users table (patients register here)
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'patient'
        )
    ''')

    # Patient profiles table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS patient_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_email TEXT UNIQUE NOT NULL,
            phone TEXT,
            age INTEGER,
            gender TEXT,
            blood_group TEXT,
            allergies TEXT,
            emergency_contact TEXT,
            emergency_phone TEXT,
            address TEXT,
            FOREIGN KEY (user_email) REFERENCES users(email)
        )
    ''')

    # Doctors table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS doctors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doctor_name TEXT NOT NULL,
            specialization TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')

    # Doctor availability table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS doctor_availability (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doctor_id INTEGER NOT NULL,
            day_of_week TEXT NOT NULL,
            time_slots TEXT NOT NULL,
            FOREIGN KEY (doctor_id) REFERENCES doctors(id)
        )
    ''')

    # Appointments table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_email TEXT NOT NULL,
            doctor_name TEXT NOT NULL,
            appointment_date TEXT NOT NULL,
            appointment_time TEXT NOT NULL,
            problem TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending',
            visited_other_doctor TEXT NOT NULL DEFAULT 'No',
            previous_doctor_name TEXT,
            report_filename TEXT
        )
    ''')

    # Prescriptions table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS prescriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            appointment_id INTEGER NOT NULL,
            doctor_name TEXT NOT NULL,
            patient_email TEXT NOT NULL,
            diagnosis TEXT NOT NULL,
            medicines TEXT NOT NULL,
            notes TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (appointment_id) REFERENCES appointments(id)
        )
    ''')

    # Ratings table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            appointment_id INTEGER UNIQUE NOT NULL,
            patient_email TEXT NOT NULL,
            doctor_name TEXT NOT NULL,
            rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
            review TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (appointment_id) REFERENCES appointments(id)
        )
    ''')

    # Vitals table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS vitals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_email TEXT NOT NULL,
            weight TEXT,
            blood_pressure TEXT,
            temperature TEXT,
            blood_sugar TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_email) REFERENCES users(email)
        )
    ''')

    # Messages table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_email TEXT NOT NULL,
            receiver_email TEXT NOT NULL,
            content TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')



    # Pharmacy table
    cur.execute('''
        CREATE TABLE IF NOT EXISTS pharmacy (
            medicine_name TEXT PRIMARY KEY,
            stock_quantity INTEGER NOT NULL,
            price REAL NOT NULL,
            expiry_date TEXT
        )
    ''')

    # Migrate existing tables (add columns if missing)
    migrations = [
        "ALTER TABLE appointments ADD COLUMN visited_other_doctor TEXT NOT NULL DEFAULT 'No'",
        "ALTER TABLE appointments ADD COLUMN previous_doctor_name TEXT",
        "ALTER TABLE appointments ADD COLUMN report_filename TEXT",
        "ALTER TABLE doctors ADD COLUMN phone TEXT",
        "ALTER TABLE doctors ADD COLUMN experience INTEGER",
        "ALTER TABLE doctors ADD COLUMN qualification TEXT",
        "ALTER TABLE doctors ADD COLUMN about TEXT",
        "ALTER TABLE doctors ADD COLUMN consultation_fee REAL",
        "ALTER TABLE doctors ADD COLUMN hospital_name TEXT"
    ]
    for sql in migrations:
        try:
            cur.execute(sql)
        except sqlite3.OperationalError:
            pass

    # Seed default admin account (hashed password)
    cur.execute("SELECT * FROM users WHERE email = 'admin' AND role = 'admin'")
    if not cur.fetchone():
        cur.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
            ('Administrator', 'admin', generate_password_hash('admin123'), 'admin')
        )

    # Re-hash existing plain-text passwords (one-time migration)
    users = cur.execute("SELECT id, password FROM users").fetchall()
    for u in users:
        if not u['password'].startswith('pbkdf2:') and not u['password'].startswith('scrypt:'):
            cur.execute("UPDATE users SET password = ? WHERE id = ?",
                        (generate_password_hash(u['password']), u['id']))

    doctors = cur.execute("SELECT id, password FROM doctors").fetchall()
    for d in doctors:
        if not d['password'].startswith('pbkdf2:') and not d['password'].startswith('scrypt:'):
            cur.execute("UPDATE doctors SET password = ? WHERE id = ?",
                        (generate_password_hash(d['password']), d['id']))

    conn.commit()
    conn.close()

# ─── Auth Decorators ──────────────────────────────────────────────
def login_required(f):
    """Redirect to login if user is not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_email' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(role):
    """Restrict access to a specific role."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') != role:
                flash('Unauthorized access.', 'error')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ─── Routes: Public ───────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip()
        password = request.form['password'].strip()

        conn = get_db()

        # Check users table (patients & admin)
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user['password'], password):
            session['user_email'] = user['email']
            session['user_name'] = user['name']
            session['role'] = user['role']
            conn.close()
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            else:
                return redirect(url_for('patient_dashboard'))

        # Check doctors table
        doctor = conn.execute("SELECT * FROM doctors WHERE username = ?", (email,)).fetchone()
        if doctor and check_password_hash(doctor['password'], password):
            session['user_email'] = doctor['username']
            session['user_name'] = doctor['doctor_name']
            session['role'] = 'doctor'
            conn.close()
            return redirect(url_for('doctor_dashboard'))

        conn.close()
        flash('Login failed. Invalid credentials.', 'error')

    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip()
        password = request.form['password'].strip()
        confirm = request.form['confirm_password'].strip()

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('register.html')

        conn = get_db()
        existing = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            conn.close()
            flash('Email already registered.', 'error')
            return render_template('register.html')

        conn.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
            (name, email, generate_password_hash(password), 'patient')
        )
        conn.commit()
        conn.close()

        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'success')
    return redirect(url_for('login'))

# ─── Routes: Patient ─────────────────────────────────────────────
@app.route('/patient_dashboard')
@login_required
@role_required('patient')
def patient_dashboard():
    conn = get_db()
    page = request.args.get('page', 1, type=int)
    per_page = 10
    offset = (page - 1) * per_page

    # Total counts
    total_all = conn.execute(
        "SELECT COUNT(*) FROM appointments WHERE patient_email = ?",
        (session['user_email'],)
    ).fetchone()[0]
    approved = conn.execute(
        "SELECT COUNT(*) FROM appointments WHERE patient_email = ? AND status = 'Approved'",
        (session['user_email'],)
    ).fetchone()[0]
    pending = conn.execute(
        "SELECT COUNT(*) FROM appointments WHERE patient_email = ? AND status = 'Pending'",
        (session['user_email'],)
    ).fetchone()[0]

    # Paginated appointments
    appointments = conn.execute(
        "SELECT * FROM appointments WHERE patient_email = ? ORDER BY appointment_date DESC LIMIT ? OFFSET ?",
        (session['user_email'], per_page, offset)
    ).fetchall()

    total_pages = (total_all + per_page - 1) // per_page

    # Check which appointments have prescriptions and ratings
    appt_ids = [a['id'] for a in appointments]
    prescribed_ids = set()
    rated_ids = set()
    if appt_ids:
        placeholders = ','.join('?' * len(appt_ids))
        rows = conn.execute(
            f"SELECT appointment_id FROM prescriptions WHERE appointment_id IN ({placeholders})",
            (appt_ids)
        ).fetchall()
        prescribed_ids = {r['appointment_id'] for r in rows}

        rows2 = conn.execute(
            f"SELECT appointment_id FROM ratings WHERE appointment_id IN ({placeholders})",
            (appt_ids)
        ).fetchall()
        rated_ids = {r['appointment_id'] for r in rows2}

    # Tomorrow's reminders
    tomorrow = str(date.today() + timedelta(days=1))
    reminders = conn.execute(
        "SELECT * FROM appointments WHERE patient_email = ? AND appointment_date = ? AND status = 'Approved'",
        (session['user_email'], tomorrow)
    ).fetchall()
    
    conn.close()

    return render_template(
        'patient_dashboard.html',
        appointments=appointments,
        total=total_all,
        approved=approved,
        pending=pending,
        page=page,
        total_pages=total_pages,
        reminders=reminders,
        prescribed_ids=prescribed_ids,
        rated_ids=rated_ids,
        today=str(date.today())
    )

@app.route('/book_appointment', methods=['GET', 'POST'])
@login_required
@role_required('patient')
def book_appointment():
    conn = get_db()
    doctors = conn.execute("SELECT * FROM doctors").fetchall()

    if request.method == 'POST':
        doctor_name = request.form['doctor_name']
        appointment_date = request.form['appointment_date']
        appointment_time = request.form['appointment_time']
        problem = request.form['problem'].strip()
        visited_other = request.form.get('visited_other_doctor', 'No')
        previous_doctor_name = request.form.get('previous_doctor_name', '').strip()

        if appointment_date < str(date.today()):
            flash('Invalid Date. Cannot book appointments in the past.', 'error')
            conn.close()
            return render_template('book_appointment.html', doctors=doctors)

        existing = conn.execute(
            "SELECT * FROM appointments WHERE doctor_name = ? AND appointment_date = ? AND appointment_time = ?",
            (doctor_name, appointment_date, appointment_time)
        ).fetchone()

        if existing:
            flash('Time slot already booked. Please choose another time.', 'error')
            conn.close()
            return render_template('book_appointment.html', doctors=doctors)

        if visited_other == 'Yes' and not previous_doctor_name:
            flash('Please provide the name of the previous doctor.', 'error')
            conn.close()
            return render_template('book_appointment.html', doctors=doctors)

        report_filename = None
        if visited_other == 'Yes' and 'report_file' in request.files:
            file = request.files['report_file']
            if file and file.filename:
                if not allowed_file(file.filename):
                    flash('Invalid file type. Only PDF, PNG, JPG, JPEG are allowed.', 'error')
                    conn.close()
                    return render_template('book_appointment.html', doctors=doctors)
                original_name = secure_filename(file.filename)
                timestamp = str(int(time.time()))
                report_filename = f"{timestamp}_{original_name}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], report_filename))

        conn.execute(
            "INSERT INTO appointments (patient_email, doctor_name, appointment_date, appointment_time, problem, status, visited_other_doctor, previous_doctor_name, report_filename) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (session['user_email'], doctor_name, appointment_date, appointment_time, problem, 'Pending', visited_other, previous_doctor_name or None, report_filename)
        )
        conn.commit()
        conn.close()

        flash('Appointment booked successfully!', 'success')
        return redirect(url_for('patient_dashboard'))

    conn.close()
    return render_template('book_appointment.html', doctors=doctors)

@app.route('/cancel_appointment/<int:appointment_id>')
@login_required
@role_required('patient')
def cancel_appointment(appointment_id):
    conn = get_db()
    conn.execute(
        "DELETE FROM appointments WHERE id = ? AND patient_email = ?",
        (appointment_id, session['user_email'])
    )
    conn.commit()
    conn.close()
    flash('Appointment cancelled.', 'success')
    return redirect(url_for('patient_dashboard'))

@app.route('/reschedule_appointment/<int:appointment_id>', methods=['POST'])
@login_required
@role_required('patient')
def reschedule_appointment(appointment_id):
    new_date = request.form['new_date']
    new_time = request.form['new_time']

    if new_date < str(date.today()):
        flash('Cannot reschedule to a past date.', 'error')
        return redirect(url_for('patient_dashboard'))

    conn = get_db()
    # Check appointment belongs to patient and is pending
    appt = conn.execute(
        "SELECT * FROM appointments WHERE id = ? AND patient_email = ? AND status = 'Pending'",
        (appointment_id, session['user_email'])
    ).fetchone()

    if not appt:
        conn.close()
        flash('Appointment not found or cannot be rescheduled.', 'error')
        return redirect(url_for('patient_dashboard'))

    # Check new slot availability
    existing = conn.execute(
        "SELECT * FROM appointments WHERE doctor_name = ? AND appointment_date = ? AND appointment_time = ? AND id != ?",
        (appt['doctor_name'], new_date, new_time, appointment_id)
    ).fetchone()

    if existing:
        conn.close()
        flash('The new time slot is already booked.', 'error')
        return redirect(url_for('patient_dashboard'))

    conn.execute(
        "UPDATE appointments SET appointment_date = ?, appointment_time = ? WHERE id = ?",
        (new_date, new_time, appointment_id)
    )
    conn.commit()
    conn.close()

    flash('Appointment rescheduled successfully!', 'success')
    return redirect(url_for('patient_dashboard'))

# ─── Routes: Patient Profile ─────────────────────────────────────
@app.route('/patient_profile', methods=['GET', 'POST'])
@login_required
@role_required('patient')
def patient_profile():
    conn = get_db()

    if request.method == 'POST':
        phone = request.form.get('phone', '').strip()
        age = request.form.get('age', '').strip()
        gender = request.form.get('gender', '').strip()
        blood_group = request.form.get('blood_group', '').strip()
        allergies = request.form.get('allergies', '').strip()
        emergency_contact = request.form.get('emergency_contact', '').strip()
        emergency_phone = request.form.get('emergency_phone', '').strip()
        address = request.form.get('address', '').strip()

        existing = conn.execute(
            "SELECT * FROM patient_profiles WHERE user_email = ?",
            (session['user_email'],)
        ).fetchone()

        if existing:
            conn.execute(
                """UPDATE patient_profiles SET phone=?, age=?, gender=?, blood_group=?,
                   allergies=?, emergency_contact=?, emergency_phone=?, address=?
                   WHERE user_email=?""",
                (phone, int(age) if age else None, gender, blood_group,
                 allergies, emergency_contact, emergency_phone, address,
                 session['user_email'])
            )
        else:
            conn.execute(
                """INSERT INTO patient_profiles
                   (user_email, phone, age, gender, blood_group, allergies,
                    emergency_contact, emergency_phone, address)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (session['user_email'], phone, int(age) if age else None,
                 gender, blood_group, allergies, emergency_contact,
                 emergency_phone, address)
            )

        conn.commit()
        conn.close()
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('patient_profile'))

    profile = conn.execute(
        "SELECT * FROM patient_profiles WHERE user_email = ?",
        (session['user_email'],)
    ).fetchone()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (session['user_email'],)
    ).fetchone()

    conn.close()
    return render_template('patient_profile.html', profile=profile, user=user)

# ─── Routes: Medical History ─────────────────────────────────────
@app.route('/medical_history')
@login_required
@role_required('patient')
def medical_history():
    conn = get_db()

    # Get all appointments with prescriptions
    appointments = conn.execute(
        """SELECT a.*, p.diagnosis, p.medicines, p.notes as prescription_notes, p.created_at as prescription_date
           FROM appointments a
           LEFT JOIN prescriptions p ON a.id = p.appointment_id
           WHERE a.patient_email = ?
           ORDER BY a.appointment_date DESC""",
        (session['user_email'],)
    ).fetchall()

    conn.close()
    return render_template('medical_history.html', appointments=appointments)

# ─── API Routes ──────────────────────────────────────────────────

@app.route('/api/doctors')
def api_doctors():
    conn = get_db()
    doctors = conn.execute("SELECT * FROM doctors").fetchall()
    conn.close()
    return jsonify([dict(row) for row in doctors])

@app.route('/api/doctor_slots/<string:doctor_name>/<string:date>')
def api_doctor_slots(doctor_name, date):
    all_slots = ["09:00 AM", "10:00 AM", "11:00 AM", "12:00 PM", "01:00 PM", "02:00 PM", "03:00 PM", "04:00 PM"]
    conn = get_db()
    booked = conn.execute(
        "SELECT appointment_time FROM appointments WHERE doctor_name = ? AND appointment_date = ?",
        (doctor_name, date)
    ).fetchall()
    conn.close()
    booked_slots = [row['appointment_time'] for row in booked]
    available = [s for s in all_slots if s not in booked_slots]
    return jsonify({'slots': available})

# ─── Routes: Patient Ratings ─────────────────────────────────────
@app.route('/rate_appointment/<int:appointment_id>', methods=['POST'])
@login_required
@role_required('patient')
def rate_appointment(appointment_id):
    rating = int(request.form['rating'])
    review = request.form.get('review', '').strip()

    conn = get_db()

    # Verify appointment belongs to patient and is either Approved or Completed
    appt = conn.execute(
        "SELECT * FROM appointments WHERE id = ? AND patient_email = ? AND status IN ('Approved', 'Completed')",
        (appointment_id, session['user_email'])
    ).fetchone()

    if not appt:
        conn.close()
        flash('Cannot rate this appointment.', 'error')
        return redirect(url_for('patient_dashboard'))

    # Check if already rated
    existing = conn.execute(
        "SELECT * FROM ratings WHERE appointment_id = ?", (appointment_id,)
    ).fetchone()

    if existing:
        conn.close()
        flash('You have already rated this appointment.', 'error')
        return redirect(url_for('patient_dashboard'))

    conn.execute(
        "INSERT INTO ratings (appointment_id, patient_email, doctor_name, rating, review, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (appointment_id, session['user_email'], appt['doctor_name'], rating, review, str(datetime.now()))
    )
    conn.commit()
    conn.close()

    flash('Thank you for your feedback!', 'success')
    return redirect(url_for('patient_dashboard'))

# ─── Routes: File Uploads ─────────────────────────────────────────
@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    """Serve an uploaded report file."""
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

# ─── Routes: Doctor ───────────────────────────────────────────────
@app.route('/doctor_dashboard')
@login_required
@role_required('doctor')
def doctor_dashboard():
    conn = get_db()
    page = request.args.get('page', 1, type=int)
    per_page = 10
    offset = (page - 1) * per_page

    total_all = conn.execute(
        "SELECT COUNT(*) FROM appointments WHERE doctor_name = ?",
        (session['user_name'],)
    ).fetchone()[0]

    appointments = conn.execute(
        "SELECT * FROM appointments WHERE doctor_name = ? ORDER BY appointment_date DESC LIMIT ? OFFSET ?",
        (session['user_name'], per_page, offset)
    ).fetchall()

    total_pages = (total_all + per_page - 1) // per_page

    today = str(date.today())
    today_count = conn.execute(
        "SELECT COUNT(*) FROM appointments WHERE doctor_name = ? AND appointment_date = ?",
        (session['user_name'], today)
    ).fetchone()[0]

    # Average rating
    avg_rating = conn.execute(
        "SELECT AVG(rating) FROM ratings WHERE doctor_name = ?",
        (session['user_name'],)
    ).fetchone()[0]
    avg_rating = round(avg_rating, 1) if avg_rating else 0

    total_ratings = conn.execute(
        "SELECT COUNT(*) FROM ratings WHERE doctor_name = ?",
        (session['user_name'],)
    ).fetchone()[0]

    # Check which appointments have prescriptions
    appt_ids = [a['id'] for a in appointments]
    prescribed_ids = set()
    rated_ids = set()
    if appt_ids:
        placeholders = ','.join('?' * len(appt_ids))
        rows = conn.execute(
            f"SELECT appointment_id FROM prescriptions WHERE appointment_id IN ({placeholders})",
            appt_ids
        ).fetchall()
        prescribed_ids = {r['appointment_id'] for r in rows}

        rows2 = conn.execute(
            f"SELECT appointment_id FROM ratings WHERE appointment_id IN ({placeholders})",
            appt_ids
        ).fetchall()
        rated_ids = {r['appointment_id'] for r in rows2}
    else:
        rated_ids = set()

    conn.close()

    return render_template(
        'doctor_dashboard.html',
        appointments=appointments,
        today_count=today_count,
        avg_rating=avg_rating,
        total_ratings=total_ratings,
        prescribed_ids=prescribed_ids,
        rated_ids=rated_ids,
        page=page,
        total_pages=total_pages
    )

@app.route('/approve_appointment/<int:appointment_id>')
@login_required
@role_required('doctor')
def approve_appointment(appointment_id):
    conn = get_db()
    # Security check: Ensure appointment belongs to the logged-in doctor
    appt = conn.execute("SELECT id FROM appointments WHERE id = ? AND doctor_name = ?", 
                       (appointment_id, session['user_name'])).fetchone()
    if not appt:
        conn.close()
        flash('Appointment not found or unauthorized.', 'error')
        return redirect(url_for('doctor_dashboard'))
        
    conn.execute("UPDATE appointments SET status = 'Approved' WHERE id = ?", (appointment_id,))
    conn.commit()
    conn.close()
    flash('Appointment approved.', 'success')
    return redirect(url_for('doctor_dashboard'))

@app.route('/reject_appointment/<int:appointment_id>')
@login_required
@role_required('doctor')
def reject_appointment(appointment_id):
    conn = get_db()
    # Security check: Ensure appointment belongs to the logged-in doctor
    appt = conn.execute("SELECT id FROM appointments WHERE id = ? AND doctor_name = ?", 
                       (appointment_id, session['user_name'])).fetchone()
    if not appt:
        conn.close()
        flash('Appointment not found or unauthorized.', 'error')
        return redirect(url_for('doctor_dashboard'))
        
    conn.execute("UPDATE appointments SET status = 'Rejected' WHERE id = ?", (appointment_id,))
    conn.commit()
    conn.close()
    flash('Appointment rejected.', 'success')
    return redirect(url_for('doctor_dashboard'))

# ─── Routes: Doctor Profile ─────────────────────────────────────
@app.route('/doctor_profile', methods=['GET', 'POST'])
@login_required
@role_required('doctor')
def doctor_profile():
    conn = get_db()

    if request.method == 'POST':
        conn.execute(
            """UPDATE doctors SET specialization = ?, phone = ?, experience = ?, 
               qualification = ?, about = ?, consultation_fee = ?, hospital_name = ? 
               WHERE username = ?""",
            (
                request.form.get('specialization', '').strip(),
                request.form.get('phone', '').strip(),
                request.form.get('experience', '').strip() or None,
                request.form.get('qualification', '').strip(),
                request.form.get('about', '').strip(),
                request.form.get('consultation_fee', '').strip() or None,
                request.form.get('hospital_name', '').strip(),
                session['user_email']
            )
        )
        conn.commit()
        conn.close()
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('doctor_profile'))

    doctor = conn.execute(
        "SELECT * FROM doctors WHERE username = ?",
        (session['user_email'],)
    ).fetchone()
    conn.close()

    return render_template('doctor_profile.html', doctor=doctor)

# ─── Routes: Prescriptions ───────────────────────────────────────
@app.route('/write_prescription/<int:appointment_id>', methods=['POST'])
@login_required
@role_required('doctor')
def write_prescription(appointment_id):
    diagnosis = request.form['diagnosis'].strip()
    medicines = request.form['medicines'].strip()
    notes = request.form.get('notes', '').strip()

    conn = get_db()

    appt = conn.execute(
        "SELECT * FROM appointments WHERE id = ? AND doctor_name = ?",
        (appointment_id, session['user_name'])
    ).fetchone()

    if not appt:
        conn.close()
        flash('Appointment not found.', 'error')
        return redirect(url_for('doctor_dashboard'))

    # Check if already prescribed
    existing = conn.execute(
        "SELECT * FROM prescriptions WHERE appointment_id = ?", (appointment_id,)
    ).fetchone()

    if existing:
        conn.close()
        flash('Prescription already written for this appointment.', 'error')
        return redirect(url_for('doctor_dashboard'))

    conn.execute(
        "INSERT INTO prescriptions (appointment_id, doctor_name, patient_email, diagnosis, medicines, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (appointment_id, session['user_name'], appt['patient_email'], diagnosis, medicines, notes, str(datetime.now()))
    )
    # Update appointment status to Completed
    conn.execute("UPDATE appointments SET status = 'Completed' WHERE id = ?", (appointment_id,))
    conn.commit()
    conn.close()

    flash('Prescription saved successfully!', 'success')
    return redirect(url_for('doctor_dashboard'))

@app.route('/view_prescription/<int:appointment_id>')
@login_required
def view_prescription(appointment_id):
    conn = get_db()

    prescription = conn.execute(
        "SELECT p.*, a.appointment_date, a.appointment_time, a.problem FROM prescriptions p JOIN appointments a ON p.appointment_id = a.id WHERE p.appointment_id = ?",
        (appointment_id,)
    ).fetchone()

    if not prescription:
        conn.close()
        flash('Prescription not found.', 'error')
        return redirect(url_for('patient_dashboard'))

    # Get patient profile for print
    profile = conn.execute(
        "SELECT * FROM patient_profiles WHERE user_email = ?",
        (prescription['patient_email'],)
    ).fetchone()

    patient = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (prescription['patient_email'],)
    ).fetchone()

    conn.close()
    return render_template('view_prescription.html', prescription=prescription, profile=profile, patient=patient)

# ─── Routes: Admin ────────────────────────────────────────────────
@app.route('/admin_dashboard')
@login_required
@role_required('admin')
def admin_dashboard():
    conn = get_db()
    total_patients = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'patient'").fetchone()[0]
    total_doctors = conn.execute("SELECT COUNT(*) FROM doctors").fetchone()[0]
    total_appointments = conn.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
    approved_count = conn.execute("SELECT COUNT(*) FROM appointments WHERE status = 'Approved'").fetchone()[0]
    pending_count = conn.execute("SELECT COUNT(*) FROM appointments WHERE status = 'Pending'").fetchone()[0]
    rejected_count = conn.execute("SELECT COUNT(*) FROM appointments WHERE status = 'Rejected'").fetchone()[0]

    doctors = conn.execute("SELECT * FROM doctors").fetchall()

    # Monthly appointment data (last 6 months)
    monthly_data = []
    for i in range(5, -1, -1):
        d = date.today().replace(day=1)
        for _ in range(i):
            d = (d - timedelta(days=1)).replace(day=1)
        month_start = d.strftime('%Y-%m-01')
        if d.month == 12:
            month_end = f"{d.year + 1}-01-01"
        else:
            month_end = f"{d.year}-{d.month + 1:02d}-01"
        count = conn.execute(
            "SELECT COUNT(*) FROM appointments WHERE appointment_date >= ? AND appointment_date < ?",
            (month_start, month_end)
        ).fetchone()[0]
        monthly_data.append({'month': d.strftime('%b %Y'), 'count': count})

    # Doctor performance (top doctors by appointments)
    doctor_stats = conn.execute("""
        SELECT d.doctor_name, d.specialization,
               COUNT(a.id) as total_appointments,
               SUM(CASE WHEN a.status = 'Approved' THEN 1 ELSE 0 END) as approved,
               COALESCE(AVG(r.rating), 0) as avg_rating,
               COUNT(r.id) as total_ratings
        FROM doctors d
        LEFT JOIN appointments a ON d.doctor_name = a.doctor_name
        LEFT JOIN ratings r ON d.doctor_name = r.doctor_name
        GROUP BY d.id
        ORDER BY total_appointments DESC
    """).fetchall()

    conn.close()

    return render_template(
        'admin_dashboard.html',
        total_patients=total_patients,
        total_doctors=total_doctors,
        total_appointments=total_appointments,
        approved_count=approved_count,
        pending_count=pending_count,
        rejected_count=rejected_count,
        doctors=doctors,
        monthly_data=monthly_data,
        doctor_stats=doctor_stats
    )

@app.route('/add_doctor', methods=['POST'])
@login_required
@role_required('admin')
def add_doctor():
    name = request.form['doctor_name'].strip()
    specialization = request.form['specialization'].strip()
    username = request.form['username'].strip()
    password = request.form['password'].strip()

    conn = get_db()

    existing = conn.execute("SELECT * FROM doctors WHERE username = ?", (username,)).fetchone()
    if existing:
        conn.close()
        flash('Doctor username already exists.', 'error')
        return redirect(url_for('admin_dashboard'))

    conn.execute(
        "INSERT INTO doctors (doctor_name, specialization, username, password) VALUES (?, ?, ?, ?)",
        (name, specialization, username, generate_password_hash(password))
    )
    conn.commit()
    conn.close()

    flash('Doctor added successfully!', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/delete_doctor/<int:doctor_id>')
@login_required
@role_required('admin')
def delete_doctor(doctor_id):
    conn = get_db()
    conn.execute("DELETE FROM doctors WHERE id = ?", (doctor_id,))
    conn.commit()
    conn.close()
    flash('Doctor removed.', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/manage_availability/<int:doctor_id>', methods=['POST'])
@login_required
@role_required('admin')
def manage_availability(doctor_id):
    days = request.form.getlist('days')
    time_slots = request.form.get('time_slots', '').strip()

    conn = get_db()
    # Clear existing availability
    conn.execute("DELETE FROM doctor_availability WHERE doctor_id = ?", (doctor_id,))

    for day in days:
        conn.execute(
            "INSERT INTO doctor_availability (doctor_id, day_of_week, time_slots) VALUES (?, ?, ?)",
            (doctor_id, day, time_slots)
        )

    conn.commit()
    conn.close()
    flash('Doctor availability updated!', 'success')
    return redirect(url_for('admin_dashboard'))

# ─── API: Get doctor availability (for booking form) ──────────────
@app.route('/api/doctor_slots/<doctor_name>/<appt_date>')
@login_required
def get_doctor_slots(doctor_name, appt_date):
    """Return available time slots for a doctor on a given date."""
    conn = get_db()

    doctor = conn.execute("SELECT id FROM doctors WHERE doctor_name = ?", (doctor_name,)).fetchone()
    if not doctor:
        conn.close()
        return jsonify({'slots': []})

    # Get day of week
    try:
        dt = datetime.strptime(appt_date, '%Y-%m-%d')
        day_name = dt.strftime('%A')
    except ValueError:
        conn.close()
        return jsonify({'slots': []})

    avail = conn.execute(
        "SELECT time_slots FROM doctor_availability WHERE doctor_id = ? AND day_of_week = ?",
        (doctor['id'], day_name)
    ).fetchone()

    if not avail:
        # Default slots if no availability set
        all_slots = ['09:00 AM', '10:00 AM', '11:00 AM', '12:00 PM',
                     '01:00 PM', '02:00 PM', '03:00 PM', '04:00 PM']
    else:
        all_slots = [s.strip() for s in avail['time_slots'].split(',')]

    # Remove already booked slots
    booked = conn.execute(
        "SELECT appointment_time FROM appointments WHERE doctor_name = ? AND appointment_date = ?",
        (doctor_name, appt_date)
    ).fetchall()
    booked_times = {b['appointment_time'] for b in booked}
    available = [s for s in all_slots if s not in booked_times]

    conn.close()
    return jsonify({'slots': available})

# ═══════════════════════════════════════════════════════════════════
# ADVANCED FEATURES ROUTES
# ═══════════════════════════════════════════════════════════════════

@app.route('/log_vitals', methods=['POST'])
def log_vitals():
    if 'user_email' not in session or session.get('role') != 'patient':
        return redirect(url_for('index'))
    
    weight = request.form.get('weight')
    bp = request.form.get('blood_pressure')
    temp = request.form.get('temperature')
    sugar = request.form.get('blood_sugar')
    
    conn = get_db()
    conn.execute('''
        INSERT INTO vitals (patient_email, weight, blood_pressure, temperature, blood_sugar)
        VALUES (?, ?, ?, ?, ?)
    ''', (session['user_email'], weight, bp, temp, sugar))
    conn.commit()
    conn.close()
    
    flash('Vitals logged successfully!', 'success')
    return redirect(url_for('health_tracker'))

@app.route('/health_tracker')
def health_tracker():
    if 'user_email' not in session or session.get('role') != 'patient':
        return redirect(url_for('index'))
    
    conn = get_db()
    vitals_history = conn.execute('''
        SELECT * FROM vitals WHERE patient_email = ? ORDER BY timestamp DESC
    ''', (session['user_email'],)).fetchall()
    conn.close()
    
    return render_template('health_tracker.html', vitals_history=vitals_history)

@app.route('/api/vitals_data')
def get_vitals_data():
    if 'user_email' not in session:
        return jsonify({'dates': [], 'weight': [], 'sugar': [], 'temp': []})
    
    email = request.args.get('email', session['user_email'])
    # Only doctors or the patient themselves can see this
    if session.get('role') == 'patient' and email != session['user_email']:
        return jsonify({'dates': [], 'weight': [], 'sugar': [], 'temp': []})

    conn = get_db()
    data = conn.execute('''
        SELECT weight, blood_pressure, temperature, blood_sugar, timestamp 
        FROM vitals WHERE patient_email = ? 
        ORDER BY timestamp ASC LIMIT 10
    ''', (email,)).fetchall()
    conn.close()
    
    result = {
        'dates': [row['timestamp'].split(' ')[0] for row in data],
        'weight': [row['weight'] for row in data],
        'sugar': [row['blood_sugar'] for row in data],
        'temp': [row['temperature'] for row in data]
    }
    return jsonify(result)

@app.route('/messages')
def messages():
    if 'user_email' not in session:
        return redirect(url_for('index'))
    
    conn = get_db()
    user_email = session['user_email']
    
    if session.get('role') == 'patient':
        # Patients see doctors they've had appointments with
        contacts = conn.execute('''
            SELECT DISTINCT d.username as email, a.doctor_name as name, 'Doctor' as role 
            FROM appointments a JOIN doctors d ON a.doctor_name = d.doctor_name
            WHERE a.patient_email = ?
        ''', (user_email,)).fetchall()
    else:
        # Doctors see patients they have appointments with
        contacts = conn.execute('''
            SELECT DISTINCT a.patient_email as email, u.name as name, 'Patient' as role 
            FROM appointments a JOIN users u ON a.patient_email = u.email
            WHERE a.doctor_name = ?
        ''', (session['user_name'],)).fetchall()
    
    conn.close()
    return render_template('messages.html', contacts=contacts)

@app.route('/api/get_messages')
def get_messages():
    if 'user_email' not in session:
        return jsonify([])
    
    contact_email = request.args.get('contact')
    user_email = session['user_email']
    
    conn = get_db()
    msg_list = conn.execute('''
        SELECT * FROM messages 
        WHERE (sender_email = ? AND receiver_email = ?) 
           OR (sender_email = ? AND receiver_email = ?)
        ORDER BY timestamp ASC
    ''', (user_email, contact_email, contact_email, user_email)).fetchall()
    
    # Mark as read
    conn.execute('''
        UPDATE messages SET is_read = 1 
        WHERE sender_email = ? AND receiver_email = ?
    ''', (contact_email, user_email))
    conn.commit()
    conn.close()
    
    return jsonify([dict(row) for row in msg_list])

@app.route('/send_message', methods=['POST'])
def send_message():
    if 'user_email' not in session:
        return jsonify({'status': 'error'})
    
    receiver = request.form.get('receiver')
    content = request.form.get('content')
    
    if not content:
        return jsonify({'status': 'error'})
        
    conn = get_db()
    conn.execute('''
        INSERT INTO messages (sender_email, receiver_email, content)
        VALUES (?, ?, ?)
    ''', (session['user_email'], receiver, content))
    conn.commit()
    conn.close()
    
    return jsonify({'status': 'success'})



@app.route('/pharmacy_management')
def pharmacy_management():
    if 'user_email' not in session or session.get('role') != 'admin':
        return redirect(url_for('index'))
    
    conn = get_db()
    stock = conn.execute('SELECT * FROM pharmacy ORDER BY medicine_name ASC').fetchall()
    conn.close()
    today_date = str(date.today())
    return render_template('pharmacy_management.html', stock=stock, today_date=today_date)

@app.route('/update_pharmacy', methods=['POST'])
def update_pharmacy():
    if 'user_email' not in session or session.get('role') != 'admin':
        return redirect(url_for('index'))
    
    name = request.form.get('medicine_name')
    qty = request.form.get('stock_quantity')
    price = request.form.get('price')
    expiry = request.form.get('expiry_date')
    
    conn = get_db()
    conn.execute('''
        INSERT INTO pharmacy (medicine_name, stock_quantity, price, expiry_date)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(medicine_name) DO UPDATE SET
        stock_quantity = stock_quantity + excluded.stock_quantity,
        price = excluded.price,
        expiry_date = excluded.expiry_date
    ''', (name, qty, price, expiry))
    conn.commit()
    conn.close()
    
    flash('Pharmacy stock updated!', 'success')
    return redirect(url_for('pharmacy_management'))





# ─── Main ─────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    app.run(debug=True)
