
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
from functools import wraps
import pytz
import razorpay
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from authlib.integrations.flask_client import OAuth
from sqlalchemy import desc

# Load environment variables from .env file
load_dotenv()

app = Flask(__name__)

# Configuration
app.config['UPLOAD_FOLDER'] = os.path.join('static', 'images')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # Limit upload size to 16 MB

app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URI', 'mysql://root@localhost/flask_data')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'your_secret_key')
app.config['RAZORPAY_KEY_ID'] = os.getenv('RAZORPAY_KEY_ID')
app.config['RAZORPAY_SECRET_KEY'] = os.getenv('RAZORPAY_SECRET_KEY')
app.config['GOOGLE_CLIENT_ID'] = os.getenv('GOOGLE_CLIENT_ID')
app.config['GOOGLE_CLIENT_SECRET'] = os.getenv('GOOGLE_CLIENT_SECRET')

app.config['GOOGLE_REDIRECT_URI'] = os.getenv('GOOGLE_REDIRECT_URI')
from datetime import datetime, timezone


from flask_migrate import Migrate


db = SQLAlchemy(app)
migrate = Migrate(app, db)


# Initialize Razorpay client
razorpay_client = razorpay.Client(
    auth=(app.config['RAZORPAY_KEY_ID'], app.config['RAZORPAY_SECRET_KEY'])
)

oauth = OAuth(app)
google = oauth.register(
    'google',
    client_id=app.config['GOOGLE_CLIENT_ID'],
    client_secret=app.config['GOOGLE_CLIENT_SECRET'],
    authorize_url='https://accounts.google.com/o/oauth2/auth',
    authorize_params=None,
    access_token_url='https://oauth2.googleapis.com/token',
    access_token_params=None,
    refresh_token_url=None,
    redirect_uri=app.config['GOOGLE_REDIRECT_URI'],
    client_kwargs={'scope': 'openid profile email'},
    jwks_uri='https://www.googleapis.com/oauth2/v3/certs'
)

ist = pytz.timezone('Asia/Kolkata')
# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    
    
class Product(db.Model):
    student_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(255), nullable=False)
    



# Routes
@app.route('/')
def index():
    products = Product.query.all()
    return render_template('index.html', products=products)

@app.route('/profile')
def profile():
    return render_template('profile.html')

@app.route('/crowd')
def crowd():
    return render_template('crowd.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash('Login successful!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid email or password. Please try again.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    session.pop('username', None)
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        existing_user = User.query.filter((User.username == username) | (User.email == email)).first()

        if existing_user:
            flash('Username or email already in use. Choose a different one.', 'danger')
        else:
            hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
            new_user = User(username=username, email=email, password=hashed_password)
            db.session.add(new_user)
            db.session.commit()

            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

# Google OAuth Routes

import binascii

@app.route('/google_login')
def google_login():
    # Generate a nonce
    nonce = binascii.b2a_hex(os.urandom(16)).decode('utf-8')
    session['nonce'] = nonce

    redirect_uri = url_for('google_authorize', _external=True)
    return google.authorize_redirect(redirect_uri, nonce=nonce)


@app.route('/google_authorize')
def google_authorize():
    try:
        # Exchange the authorization code for a token
        token = google.authorize_access_token()
        nonce = session.get('nonce')

        # Fetch user info from the token with nonce
        user_info = google.parse_id_token(token, nonce=nonce)
        email = user_info['email']
        username = user_info['name']

        # Check if the user exists in the database
        user = User.query.filter_by(email=email).first()
        if not user:
            # Register the new user if not found
            user = User(
                username=username,
                email=email,
                password=generate_password_hash('')  # Default or empty password
            )
            db.session.add(user)
            db.session.commit()
        
        # Log the user in
        session['user_id'] = user.id
        session['username'] = user.username
        flash('Login successful!', 'success')
        return redirect(url_for('index'))

    except Exception as e:
        flash(f'An error occurred: {e}', 'danger')
        return redirect(url_for('login'))



# Admin dashboard
@app.route('/admin')
def admin_dashboard():
    if 'user_id' not in session or session.get('username') != 'admin':
        flash('You need to be an admin to access this page.', 'danger')
        return redirect(url_for('index'))

    users = User.query.all()
    products = Product.query.all()
    return render_template('admin_dashboard.html', users=users, products=products)







@app.route('/admin/manage_users')
def manage_users():
    if 'user_id' not in session or session.get('username') != 'admin':
        flash('You need to be an admin to access this page.', 'danger')
        return redirect(url_for('index'))

    users = User.query.all()
    return render_template('manage_users.html', users=users)

@app.route('/admin/edit_user/<int:user_id>', methods=['POST'])
def edit_user(user_id):
    if 'user_id' not in session or session.get('username') != 'admin':
        flash('You need to be an admin to perform this action.', 'danger')
        return redirect(url_for('index'))

    user = User.query.get(user_id)
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('manage_users'))

    user.username = request.form['username']
    user.email = request.form['email']
    db.session.commit()

    flash('User details updated successfully!', 'success')
    return redirect(url_for('manage_users'))

@app.route('/admin/delete_user/<int:user_id>')
def delete_user(user_id):
    if 'user_id' not in session or session.get('username') != 'admin':
        flash('You need to be an admin to perform this action.', 'danger')
        return redirect(url_for('index'))

    user = User.query.get(user_id)
    if not user:
        flash('User not found.', 'danger')
        return redirect(url_for('manage_users'))
    try:
        CartItem.query.filter_by(user_id = user.id).delete() 
        db.session.delete(user)
        db.session.commit()

        flash('User deleted successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f"error deleted user : {str(e)}",'danger')   
         
    return redirect(url_for('manage_users'))



# Decorator to check if user is logged in and is admin
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        user = User.query.get(session['user_id'])
        if not user or not user.is_admin:
            flash('You are not authorized to view this page.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function









# Run the application
if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        # Check if the admin user already exists using email
        if not User.query.filter_by(email='admin@example.com').first():
            hashed_password = generate_password_hash('admin_password', method='pbkdf2:sha256')
            admin = User(username='admin', email='admin@example.com', password=hashed_password, is_admin=True)
            db.session.add(admin)
            db.session.commit()
            print("Admin user created successfully!")
        else:
            print("Admin user already exists.")
        
        app.run(port=5000, debug=True)


# pip install Flask
# pip install Flask-SQLAlchemy
# pip install Werkzeug
# pip install python-dotenv
# pip install razorpay
# pip install Authlib
# pip install mysqlclient
# pip install pytz


#  flask db migrate
# flask db upgrade


