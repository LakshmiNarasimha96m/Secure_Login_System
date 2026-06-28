import os
import re
import secrets
import smtplib
import string
from datetime import datetime, timedelta
from email.message import EmailMessage
import bcrypt
from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from sqlalchemy import inspect, or_, text

app = Flask(__name__)
# In production, use a strong random secret key (e.g., os.urandom(24))
app.config['SECRET_KEY'] = 'super-secret-development-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])
EMAIL_PATTERN = r'^[^@\s]+@[^@\s]+\.[^@\s]+$'

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.session_protection = 'strong'

# --- Database Model ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(150), nullable=False)
    two_factor_enabled = db.Column(db.Boolean, default=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def generate_otp(length=6):
    return ''.join(secrets.choice(string.digits) for _ in range(length))


def send_email(subject, body, to_email):
    if not to_email:
        return False
    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = app.config['MAIL_DEFAULT_SENDER'] or 'noreply@example.com'
    message['To'] = to_email
    message.set_content(body)

    try:
        if app.config['MAIL_USERNAME'] and app.config['MAIL_PASSWORD']:
            with smtplib.SMTP(app.config['MAIL_SERVER'], app.config['MAIL_PORT']) as smtp:
                smtp.starttls()
                smtp.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
                smtp.send_message(message)
        else:
            print('Email OTP to:', to_email)
            print('Subject:', subject)
            print(body)
        return True
    except Exception as exc:
        print('Email send failed:', exc)
        return False


def clear_setup_2fa_session():
    session.pop('setup_2fa_code', None)
    session.pop('setup_2fa_expires', None)


def send_setup_2fa_code(user):
    code = generate_otp()
    session['setup_2fa_code'] = code
    session['setup_2fa_expires'] = (datetime.utcnow() + timedelta(minutes=10)).isoformat()
    return send_email(
        'Your 2FA Setup Code',
        f'Your 2FA setup code is: {code}\nIt expires in 10 minutes.',
        user.email,
    )


def is_valid_email(email):
    return bool(re.match(EMAIL_PATTERN, email))


def is_placeholder_email(email):
    return not email or email.endswith('@example.local')


def mask_email(email):
    local_part, _, domain = email.partition('@')
    if len(local_part) <= 2:
        masked_local = local_part[0] + '*' if local_part else '*'
    else:
        masked_local = local_part[0] + '*' * (len(local_part) - 2) + local_part[-1]
    return f'{masked_local}@{domain}' if domain else masked_local


def ensure_database_schema():
    db.create_all()

    inspector = inspect(db.engine)
    if not inspector.has_table('user'):
        return

    columns = {column['name'] for column in inspector.get_columns('user')}

    if 'email' not in columns:
        db.session.execute(text('ALTER TABLE user ADD COLUMN email VARCHAR(150)'))
        db.session.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_email ON user (email)'))

    if 'two_factor_enabled' not in columns:
        db.session.execute(text('ALTER TABLE user ADD COLUMN two_factor_enabled BOOLEAN DEFAULT 0'))

    db.session.execute(text("""
        UPDATE user
        SET email = lower(username || '+' || id || '@example.local')
        WHERE email IS NULL OR email = ''
    """))
    db.session.execute(text("""
        UPDATE user
        SET two_factor_enabled = 0
        WHERE two_factor_enabled IS NULL
    """))
    db.session.execute(text("""
        UPDATE user
        SET two_factor_enabled = 0
        WHERE email LIKE '%@example.local'
    """))
    db.session.commit()


with app.app_context():
    ensure_database_schema()


# --- Routes ---
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password')

        # Input Validation
        if not username or not email or not password:
            flash('Username, email, and password are required.', 'danger')
            return redirect(url_for('register'))

        if len(username) < 3 or len(username) > 150 or not re.match(r'^[A-Za-z0-9_.-]+$', username):
            flash('Username must be 3-150 characters and contain only letters, numbers, ., _, or -.', 'danger')
            return redirect(url_for('register'))

        if not is_valid_email(email):
            flash('Please enter a valid email address.', 'danger')
            return redirect(url_for('register'))

        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return redirect(url_for('register'))

        existing_user = User.query.filter(or_(User.username == username, User.email == email)).first()
        if existing_user:
            flash('Username or email already exists. Please choose another.', 'danger')
            return redirect(url_for('register'))

        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

        new_user = User(username=username, email=email, password_hash=hashed_password)
        db.session.add(new_user)
        db.session.commit()

        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))
        
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password')

        if not username or not password:
            flash('Username and password are required.', 'danger')
            return redirect(url_for('login'))

        user = User.query.filter_by(username=username).first()

        if user and bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
            if user.two_factor_enabled:
                session['pending_2fa_user_id'] = user.id
                code = generate_otp()
                session['pending_2fa_email_otp'] = code
                session['pending_2fa_email_expires'] = (datetime.utcnow() + timedelta(minutes=5)).isoformat()
                send_email(
                    'Your login OTP code',
                    f'Your login authentication code is: {code}\nIt expires in 5 minutes.',
                    user.email,
                )
                flash('A login OTP has been sent to your email.', 'info')
                return redirect(url_for('verify_2fa'))
            else:
                login_user(user)
                session.permanent = True # Manage session lifetime
                return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')

@app.route('/verify_2fa', methods=['GET', 'POST'])
def verify_2fa():
    user_id = session.get('pending_2fa_user_id')
    if not user_id:
        return redirect(url_for('login'))

    user = User.query.get(user_id)
    code = session.get('pending_2fa_email_otp')
    expires = session.get('pending_2fa_email_expires')
    if not user or not code or not expires:
        session.pop('pending_2fa_user_id', None)
        session.pop('pending_2fa_email_otp', None)
        session.pop('pending_2fa_email_expires', None)
        return redirect(url_for('login'))

    if request.method == 'POST':
        token = request.form.get('token')
        expiry_time = datetime.fromisoformat(expires)
        if datetime.utcnow() > expiry_time:
            flash('OTP has expired. Please log in again.', 'danger')
            session.pop('pending_2fa_user_id', None)
            session.pop('pending_2fa_email_otp', None)
            session.pop('pending_2fa_email_expires', None)
            return redirect(url_for('login'))

        if token == code:
            login_user(user)
            session.pop('pending_2fa_user_id', None)
            session.pop('pending_2fa_email_otp', None)
            session.pop('pending_2fa_email_expires', None)
            session.permanent = True
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email OTP code.', 'danger')

    return render_template('verify_2fa.html')

@app.route('/setup_2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    if current_user.two_factor_enabled:
        flash('2FA is already enabled.', 'info')
        return redirect(url_for('dashboard'))

    if request.method == 'POST' and request.form.get('form_name') == 'email':
        email = request.form.get('email', '').strip().lower()
        if not is_valid_email(email):
            flash('Please enter a valid Gmail/email address.', 'danger')
            return redirect(url_for('setup_2fa'))

        existing_user = User.query.filter(User.email == email, User.id != current_user.id).first()
        if existing_user:
            flash('That email is already used by another account.', 'danger')
            return redirect(url_for('setup_2fa'))

        current_user.email = email
        db.session.commit()
        clear_setup_2fa_session()
        flash('Email saved. A setup OTP will be sent to this address.', 'success')
        return redirect(url_for('setup_2fa'))

    if is_placeholder_email(current_user.email):
        return render_template(
            'setup_2fa.html',
            masked_email=None,
            needs_email=True,
            email=current_user.email,
        )

    if request.method == 'POST':
        token = request.form.get('token')
        code = session.get('setup_2fa_code')
        expires = session.get('setup_2fa_expires')
        if not code or not expires:
            flash('Setup OTP not found. Please refresh the page.', 'danger')
            return redirect(url_for('setup_2fa'))

        expiry_time = datetime.fromisoformat(expires)
        if datetime.utcnow() > expiry_time:
            flash('Setup OTP has expired. Please try again.', 'danger')
            clear_setup_2fa_session()
            return redirect(url_for('setup_2fa'))

        if token == code:
            current_user.two_factor_enabled = True
            db.session.commit()
            clear_setup_2fa_session()
            flash('Two-Factor Authentication successfully enabled!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid setup OTP code.', 'danger')
            return redirect(url_for('setup_2fa'))

    if send_setup_2fa_code(current_user):
        flash('A setup OTP has been sent to your email address.', 'info')
    else:
        clear_setup_2fa_session()
        flash('Could not send the setup OTP. Check your Gmail SMTP settings and try again.', 'danger')

    return render_template(
        'setup_2fa.html',
        masked_email=mask_email(current_user.email),
        needs_email=False,
        email=current_user.email,
    )

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
