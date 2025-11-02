from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import bcrypt
import sqlite3
import os
from functools import wraps
from datetime import datetime
import re
from cryptography.fernet import Fernet
from wtforms import Form, StringField, PasswordField, DecimalField, FileField, TextAreaField, validators
import secrets
from datetime import timedelta

app = Flask(__name__)
app.permanent_session_lifetime = timedelta(minutes=1)

app.config['SECRET_KEY'] = secrets.token_hex(32)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['ALLOWED_EXTENSIONS'] = {'png', 'jpg', 'jpeg', 'pdf'}

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Generate or load encryption key for Fernet
ENCRYPTION_KEY_FILE = 'encryption_key.key'
if os.path.exists(ENCRYPTION_KEY_FILE):
    with open(ENCRYPTION_KEY_FILE, 'rb') as f:
        encryption_key = f.read()
else:
    encryption_key = Fernet.generate_key()
    with open(ENCRYPTION_KEY_FILE, 'wb') as f:
        f.write(encryption_key)

cipher_suite = Fernet(encryption_key)


def init_db():
    """Initialize the SQLite database with required tables"""
    conn = sqlite3.connect('fintech_wallet.db')
    c = conn.cursor()
    
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        balance REAL DEFAULT 0.0,
        full_name TEXT,
        secret_note_encrypted TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')
    
    # Audit logs table
    c.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT,
        ip_address TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )''')
    
    conn.commit()
    conn.close()


def get_db():
    """Get database connection"""
    conn = sqlite3.connect('fintech_wallet.db')
    conn.row_factory = sqlite3.Row
    return conn


def log_audit(user_id, action, details=None, ip_address=None):
    """Log an audit event"""
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO audit_logs (user_id, action, details, ip_address, timestamp)
                 VALUES (?, ?, ?, ?, ?)''',
              (user_id, action, details, ip_address, datetime.now()))
    conn.commit()
    conn.close()


def validate_password_strength(password):
    """Validate password meets strength requirements"""
    errors = []
    if len(password) < 10:
        errors.append("Password must be at least 10 characters long")
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain at least one uppercase letter")
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain at least one number")
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain at least one special character")
    
    if errors:
        return False, errors
    return True, None


def password_validator(form, field):
    """WTForms custom validator for password strength"""
    if field.data:
        password = field.data
        is_valid, errors = validate_password_strength(password)
        if not is_valid and errors:
            # Raise validation error with the first error message
            raise validators.ValidationError(errors[0])


def login_required(f):
    """Decorator to require login for routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']


# WTForms Classes
class RegistrationForm(Form):
    username = StringField('Username', [
        validators.Length(min=4, max=25, message='Username must be between 4 and 25 characters'),
        validators.DataRequired(message='Username is required')
    ])
    email = StringField('Email', [
        validators.Email(message='Please enter a valid email address'),
        validators.DataRequired(message='Email is required')
    ])
    password = PasswordField('Password', [
        validators.DataRequired(message='Password is required'),
        validators.Length(min=10, message='Password must be at least 10 characters long'),
        password_validator
    ])
    confirm_password = PasswordField('Confirm Password', [
        validators.DataRequired(message='Please confirm your password'),
        validators.EqualTo('password', message='Passwords must match')
    ])


class LoginForm(Form):
    username = StringField('Username', [validators.DataRequired()])
    password = PasswordField('Password', [validators.DataRequired()])


class ProfileUpdateForm(Form):
    full_name = StringField('Full Name', [
        validators.Length(max=100),
        validators.DataRequired()
    ])
    secret_note = TextAreaField('Secret Note', [
        validators.Length(max=500)
    ])


class TransferForm(Form):
    amount = DecimalField('Amount', [
        validators.DataRequired(),
        validators.NumberRange(min=0.01, message='Amount must be greater than 0')
    ], places=2)
    transaction_type = StringField('Transaction Type', [
        validators.DataRequired(),
        validators.AnyOf(['add', 'subtract'], message='Must be either "add" or "subtract"')
    ])


# Routes
@app.route('/')
def index():
    """Home page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    form = RegistrationForm(request.form)
    if request.method == 'POST':
        if form.validate():
            username = form.username.data
            email = form.email.data
            password = form.password.data
            
            # Hash password with bcrypt
            password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            
            conn = get_db()
            c = conn.cursor()
            
            try:
                c.execute('''INSERT INTO users (username, email, password_hash)
                             VALUES (?, ?, ?)''',
                          (username, email, password_hash))
                user_id = c.lastrowid
                conn.commit()
                
                # Log registration
                log_audit(user_id, 'registration', f'User {username} registered', 
                         request.remote_addr)
                
                flash('Registration successful! Please log in.', 'success')
                conn.close()
                return redirect(url_for('login'))
            except sqlite3.IntegrityError as e:
                conn.close()
                error_msg = str(e).lower()
                if 'username' in error_msg or 'unique constraint failed: users.username' in error_msg:
                    form.username.errors.append('Username already exists')
                elif 'email' in error_msg or 'unique constraint failed: users.email' in error_msg:
                    form.email.errors.append('Email already exists')
                else:
                    flash('Registration failed. Username or email already exists.', 'danger')
    
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    form = LoginForm(request.form)
    if request.method == 'POST' and form.validate():
        username = form.username.data
        password = form.password.data
        
        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = c.fetchone()
        conn.close()
        
        if user and bcrypt.checkpw(password.encode('utf-8'), 
                                   user['password_hash'].encode('utf-8')):
            session['user_id'] = user['id']
            session['username'] = user['username']
            
            # Log login
            log_audit(user['id'], 'login', f'User {username} logged in', 
                     request.remote_addr)
            
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')
    
    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    """User logout"""
    user_id = session.get('user_id')
    username = session.get('username')
    
    # Log logout
    log_audit(user_id, 'logout', f'User {username} logged out', 
             request.remote_addr)
    
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard"""
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = c.fetchone()
    conn.close()
    
    return render_template('dashboard.html', user=user)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    """Update user profile"""
    form = ProfileUpdateForm(request.form)
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = c.fetchone()
    
    if request.method == 'POST' and form.validate():
        full_name = form.full_name.data
        secret_note = form.secret_note.data
        
        # Encrypt secret note if provided
        secret_note_encrypted = None
        if secret_note:
            secret_note_encrypted = cipher_suite.encrypt(secret_note.encode()).decode()
        
        c.execute('''UPDATE users 
                     SET full_name = ?, secret_note_encrypted = ?
                     WHERE id = ?''',
                  (full_name, secret_note_encrypted, session['user_id']))
        conn.commit()
        
        # Decrypt for display
        if secret_note_encrypted:
            try:
                decrypted_note = cipher_suite.decrypt(secret_note_encrypted.encode()).decode()
            except:
                decrypted_note = ""
        else:
            decrypted_note = ""
        
        # Log profile update
        log_audit(session['user_id'], 'profile_edit', 
                 f'User {session["username"]} updated profile', 
                 request.remote_addr)
        
        flash('Profile updated successfully!', 'success')
        
        # Refresh user data
        c.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
        user = c.fetchone()
        
        conn.close()
        return render_template('profile.html', form=form, user=user, 
                             decrypted_note=decrypted_note)
    
    # Decrypt secret note for display
    decrypted_note = ""
    if user['secret_note_encrypted'] is not None:
        try:
            decrypted_note = cipher_suite.decrypt(
                user['secret_note_encrypted'].encode()).decode()
        except:
            decrypted_note = ""
    
    # Pre-fill form
    if user['full_name']:
        form.full_name.data = user['full_name']
    if decrypted_note:
        form.secret_note.data = decrypted_note
    
    conn.close()
    return render_template('profile.html', form=form, user=user, 
                         decrypted_note=decrypted_note)


@app.route('/transfer', methods=['GET', 'POST'])
@login_required
def transfer():
    """Transfer funds (add or subtract from balance)"""
    form = TransferForm(request.form)
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = c.fetchone()
    
    if request.method == 'POST' and form.validate():
        amount = float(form.amount.data)
        transaction_type = form.transaction_type.data
        
        new_balance = user['balance']
        if transaction_type == 'add':
            new_balance += amount
            details = f'Added ${amount:.2f} to account'
        else:  # subtract
            if amount > user['balance']:
                flash('Insufficient balance.', 'danger')
                conn.close()
                return render_template('transfer.html', form=form, user=user)
            new_balance -= amount
            details = f'Subtracted ${amount:.2f} from account'
        
        c.execute('UPDATE users SET balance = ? WHERE id = ?',
                  (new_balance, session['user_id']))
        conn.commit()
        
        # Log transfer
        log_audit(session['user_id'], 'transfer', 
                 f'{details}. New balance: ${new_balance:.2f}', 
                 request.remote_addr)
        
        flash(f'Transfer successful! {details}. New balance: ${new_balance:.2f}', 'success')
        
        # Refresh user data
        c.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
        user = c.fetchone()
        
        conn.close()
        return render_template('transfer.html', form=form, user=user)
    
    conn.close()
    return render_template('transfer.html', form=form, user=user)


@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_file():
    """File upload page"""
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(request.url)
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.', 'danger')
            return redirect(request.url)
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            # Add timestamp to avoid overwrites
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"{timestamp}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            # Log file upload
            log_audit(session['user_id'], 'file_upload', 
                     f'Uploaded file: {filename}', 
                     request.remote_addr)
            
            flash(f'File {filename} uploaded successfully!', 'success')
            return redirect(url_for('upload_file'))
        else:
            flash('Invalid file type. Only .png, .jpg, .jpeg, and .pdf files are allowed.', 'danger')
    
    return render_template('upload.html')


@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    """Serve uploaded files"""
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# Error Handlers
@app.errorhandler(404)
def not_found_error(error):
    """Custom 404 error page"""
    return render_template('error.html', 
                         error_code=404, 
                         error_title='Page Not Found',
                         error_message='The page you are looking for does not exist.'), 404


@app.errorhandler(500)
def internal_error(error):
    """Custom 500 error page"""
    return render_template('error.html',
                         error_code=500,
                         error_title='Internal Server Error',
                         error_message='Something went wrong on our end. Please try again later.'), 500


if __name__ == '__main__':
    init_db()
    app.run(debug=True)

