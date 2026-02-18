from flask import Flask, render_template, request, redirect, session, flash, make_response
from flask_mail import Mail, Message
import sqlite3
import bcrypt
import random
import config
import os
from werkzeug.utils import secure_filename
import razorpay
import traceback
from utils.pdf_generator import generate_pdf

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

razorpay_client = razorpay.Client(auth=(config.RAZORPAY_KEY_ID, config.RAZORPAY_KEY_SECRET))

app.config['MAIL_SERVER'] = config.MAIL_SERVER
app.config['MAIL_PORT'] = config.MAIL_PORT
app.config['MAIL_USE_TLS'] = config.MAIL_USE_TLS
app.config['MAIL_USERNAME'] = config.MAIL_USERNAME
app.config['MAIL_PASSWORD'] = config.MAIL_PASSWORD

mail = Mail(app)

# =========================================================
# JINJA2 FILTER — converts SQLite's string timestamps to
# formatted date strings so templates can call .strftime()
# =========================================================
from datetime import datetime as _dt

@app.template_filter('strftime')
def _jinja2_filter_strftime(value, fmt='%d %b %Y'):
    """Allow {{ order.created_at | strftime('%d %b %Y') }} in templates."""
    if not value:
        return '-'
    if isinstance(value, str):
        # SQLite returns 'YYYY-MM-DD HH:MM:SS' or 'YYYY-MM-DD HH:MM:SS.ffffff'
        for pattern in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d'):
            try:
                value = _dt.strptime(value, pattern)
                break
            except ValueError:
                continue
        else:
            return value  # unparseable — return as-is
    return value.strftime(fmt)

UPLOAD_FOLDER = 'static/uploads/product_images'
ADMIN_UPLOAD_FOLDER = 'static/uploads/admin_profiles'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['ADMIN_UPLOAD_FOLDER'] = ADMIN_UPLOAD_FOLDER

DATABASE = 'smartcart.db'


def get_db_connection():
    """Return a SQLite connection with row_factory set to sqlite3.Row for dict-like access.

    detect_types=PARSE_DECLTYPES causes SQLite to convert columns declared as
    DATETIME into native Python datetime objects, so Jinja2 templates can call
    order.created_at.strftime(...) exactly as they did with PyMySQL.
    """
    conn = sqlite3.connect(
        DATABASE,
        detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create all tables if they don't already exist."""
    conn = get_db_connection()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS admin (
            admin_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT    NOT NULL,
            email         TEXT    NOT NULL UNIQUE,
            password      TEXT    NOT NULL,
            profile_image TEXT    DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            user_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            name      TEXT    NOT NULL,
            email     TEXT    NOT NULL UNIQUE,
            phone     TEXT    DEFAULT '',
            password  TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS products (
            product_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL,
            description TEXT,
            category    TEXT,
            price       REAL    NOT NULL,
            stock       INTEGER DEFAULT 100,
            image       TEXT
        );

        CREATE TABLE IF NOT EXISTS orders (
            order_id            INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id             INTEGER NOT NULL,
            razorpay_order_id   TEXT,
            razorpay_payment_id TEXT,
            amount              REAL    NOT NULL,
            payment_status      TEXT    DEFAULT 'pending',
            delivery_address    TEXT,
            created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        );

        CREATE TABLE IF NOT EXISTS order_items (
            item_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id     INTEGER NOT NULL,
            product_id   INTEGER NOT NULL,
            product_name TEXT,
            quantity     INTEGER NOT NULL,
            price        REAL    NOT NULL,
            FOREIGN KEY (order_id)   REFERENCES orders(order_id),
            FOREIGN KEY (product_id) REFERENCES products(product_id)
        );
    """)
    conn.commit()
    conn.close()


def ensure_upload_dirs():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(ADMIN_UPLOAD_FOLDER, exist_ok=True)


# =========================================================
# HOME
# =========================================================
@app.route('/')
def home():
    return redirect('/user-login')


# =========================================================
# ADMIN SIGNUP
# =========================================================
@app.route('/admin-signup', methods=['GET', 'POST'])
def admin_signup():
    if request.method == "GET":
        return render_template("admin/admin_signup.html")

    name = request.form['name']
    email = request.form['email']

    conn = get_db_connection()
    existing = conn.execute("SELECT admin_id FROM admin WHERE email=?", (email,)).fetchone()
    conn.close()

    if existing:
        flash("Email already registered. Please login.", "danger")
        return redirect('/admin-signup')

    session['signup_name'] = name
    session['signup_email'] = email
    otp = random.randint(100000, 999999)
    session['otp'] = otp

    msg = Message("SmartCart Admin OTP", sender=config.MAIL_USERNAME, recipients=[email])
    msg.body = f"Your OTP for SmartCart Admin Registration is: {otp}"
    mail.send(msg)

    flash("OTP sent to your email!", "success")
    return redirect('/verify-otp')


@app.route('/verify-otp', methods=['GET'])
def verify_otp_get():
    return render_template("admin/verify_otp.html")


@app.route('/verify-otp', methods=['POST'])
def verify_otp_post():
    user_otp = request.form['otp']
    password = request.form['password']

    if str(session.get('otp')) != str(user_otp):
        flash("Invalid OTP. Try again!", "danger")
        return redirect('/verify-otp')

    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO admin (name, email, password) VALUES (?, ?, ?)",
            (session['signup_name'], session['signup_email'], hashed)
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
        return redirect('/admin-signup')
    finally:
        conn.close()

    session.pop('otp', None)
    session.pop('signup_name', None)
    session.pop('signup_email', None)
    flash("Admin Registered Successfully!", "success")
    return redirect('/admin-login')


# =========================================================
# ADMIN FORGOT PASSWORD
# =========================================================
@app.route('/admin-forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():
    if request.method == 'GET':
        return render_template("admin/admin_forgot_password.html")

    email = request.form['email']
    conn = get_db_connection()
    admin = conn.execute("SELECT admin_id FROM admin WHERE email=?", (email,)).fetchone()
    conn.close()

    if not admin:
        flash("No account found with this email.", "danger")
        return redirect('/admin-forgot-password')

    otp = random.randint(100000, 999999)
    session['reset_otp'] = otp
    session['reset_email'] = email
    session['reset_role'] = 'admin'

    msg = Message("SmartCart Password Reset OTP", sender=config.MAIL_USERNAME, recipients=[email])
    msg.body = f"Your OTP to reset SmartCart Admin password is: {otp}. Valid for 10 minutes."
    mail.send(msg)

    flash("OTP sent to your email!", "success")
    return redirect('/verify-reset-otp')


@app.route('/verify-reset-otp', methods=['GET', 'POST'])
def verify_reset_otp():
    if request.method == 'GET':
        return render_template("admin/verify_reset_otp.html")

    user_otp = request.form['otp']
    new_password = request.form['new_password']
    confirm_password = request.form['confirm_password']

    if str(session.get('reset_otp')) != str(user_otp):
        flash("Invalid OTP!", "danger")
        return redirect('/verify-reset-otp')

    if new_password != confirm_password:
        flash("Passwords do not match!", "danger")
        return redirect('/verify-reset-otp')

    hashed = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
    role = session.get('reset_role', 'admin')
    email = session.get('reset_email')

    conn = get_db_connection()
    try:
        if role == 'admin':
            conn.execute("UPDATE admin SET password=? WHERE email=?", (hashed, email))
        else:
            conn.execute("UPDATE users SET password=? WHERE email=?", (hashed, email))
        conn.commit()
        flash("Password reset successfully! Please login.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    session.pop('reset_otp', None)
    session.pop('reset_email', None)
    session.pop('reset_role', None)

    return redirect('/admin-login' if role == 'admin' else '/user-login')


# =========================================================
# ADMIN LOGIN
# =========================================================
@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'GET':
        return render_template("admin/admin_login.html")

    email = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    admin = conn.execute("SELECT * FROM admin WHERE email=?", (email,)).fetchone()
    conn.close()

    if not admin:
        flash("Email not found! Please register first.", "danger")
        return redirect('/admin-login')

    stored = admin['password']
    if isinstance(stored, str):
        stored = stored.encode('utf-8')

    if not bcrypt.checkpw(password.encode('utf-8'), stored):
        flash("Incorrect password!", "danger")
        return redirect('/admin-login')

    session['admin_id'] = admin['admin_id']
    session['admin_name'] = admin['name']
    session['admin_email'] = admin['email']
    flash("Login Successful!", "success")
    return redirect('/admin-dashboard')


@app.route('/admin-dashboard')
def admin_dashboard():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    total_products = conn.execute("SELECT COUNT(*) as total FROM products").fetchone()['total']
    total_users    = conn.execute("SELECT COUNT(*) as total FROM users").fetchone()['total']
    total_orders   = conn.execute("SELECT COUNT(*) as total FROM orders").fetchone()['total']
    revenue_row    = conn.execute(
        "SELECT SUM(amount) as revenue FROM orders WHERE payment_status='paid'"
    ).fetchone()
    revenue = revenue_row['revenue'] or 0
    recent_orders = conn.execute("""
        SELECT o.*, u.name as user_name
        FROM orders o JOIN users u ON o.user_id = u.user_id
        ORDER BY o.created_at DESC LIMIT 5
    """).fetchall()
    conn.close()

    return render_template("admin/dashboard.html",
        admin_name=session['admin_name'],
        total_products=total_products,
        total_users=total_users,
        total_orders=total_orders,
        revenue=revenue,
        recent_orders=recent_orders
    )


@app.route('/admin-logout')
def admin_logout():
    session.pop('admin_id', None)
    session.pop('admin_name', None)
    session.pop('admin_email', None)
    flash("Logged out.", "success")
    return redirect('/admin-login')


# =========================================================
# ADMIN PRODUCTS
# =========================================================
@app.route('/admin/add-item', methods=['GET'])
def add_item_page():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')
    return render_template("admin/add_item.html")


@app.route('/admin/add-item', methods=['POST'])
def add_item():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    ensure_upload_dirs()
    name        = request.form['name']
    description = request.form['description']
    category    = request.form['category']
    price       = request.form['price']
    stock       = request.form.get('stock', 100)
    image_file  = request.files['image']

    if image_file.filename == "":
        flash("Please upload a product image!", "danger")
        return redirect('/admin/add-item')

    filename   = secure_filename(image_file.filename)
    image_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    image_file.save(image_path)

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO products (name, description, category, price, stock, image) VALUES (?, ?, ?, ?, ?, ?)",
            (name, description, category, price, stock, filename)
        )
        conn.commit()
        flash("Product added successfully!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/admin/add-item')


@app.route('/admin/item-list')
def item_list():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    search          = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn       = get_db_connection()
    categories = conn.execute("SELECT DISTINCT category FROM products").fetchall()

    query  = "SELECT * FROM products WHERE 1=1"
    params = []
    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")
    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    products = conn.execute(query, params).fetchall()
    conn.close()

    return render_template("admin/item_list.html", products=products, categories=categories)


@app.route('/admin/view-item/<int:item_id>')
def view_item(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn    = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE product_id = ?", (item_id,)).fetchone()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    return render_template("admin/view_item.html", product=product)


@app.route('/admin/update-item/<int:item_id>', methods=['GET'])
def update_item_page(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn    = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE product_id = ?", (item_id,)).fetchone()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    return render_template("admin/update_item.html", product=product)


@app.route('/admin/update-item/<int:item_id>', methods=['POST'])
def update_item(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    ensure_upload_dirs()
    name        = request.form['name']
    description = request.form['description']
    category    = request.form['category']
    price       = request.form['price']
    stock       = request.form.get('stock', 100)
    new_image   = request.files['image']

    conn    = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE product_id = ?", (item_id,)).fetchone()

    if not product:
        conn.close()
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    old_image_name = product['image']

    if new_image and new_image.filename != "":
        new_filename = secure_filename(new_image.filename)
        new_image.save(os.path.join(app.config['UPLOAD_FOLDER'], new_filename))
        old_path = os.path.join(app.config['UPLOAD_FOLDER'], old_image_name)
        if os.path.exists(old_path):
            os.remove(old_path)
        final_image = new_filename
    else:
        final_image = old_image_name

    try:
        conn.execute("""
            UPDATE products
            SET name=?, description=?, category=?, price=?, stock=?, image=?
            WHERE product_id=?
        """, (name, description, category, price, stock, final_image, item_id))
        conn.commit()
        flash("Product updated!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/admin/item-list')


@app.route('/admin/delete-item/<int:item_id>')
def delete_item(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn    = get_db_connection()
    product = conn.execute("SELECT image FROM products WHERE product_id=?", (item_id,)).fetchone()

    if not product:
        conn.close()
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    img_path = os.path.join(app.config['UPLOAD_FOLDER'], product['image'])
    if os.path.exists(img_path):
        os.remove(img_path)

    try:
        conn.execute("DELETE FROM products WHERE product_id=?", (item_id,))
        conn.commit()
        flash("Product deleted!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/admin/item-list')


# =========================================================
# ADMIN PROFILE
# =========================================================
@app.route('/admin/profile', methods=['GET'])
def admin_profile():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn  = get_db_connection()
    admin = conn.execute("SELECT * FROM admin WHERE admin_id = ?", (session['admin_id'],)).fetchone()
    conn.close()
    return render_template("admin/admin_profile.html", admin=admin)


@app.route('/admin/profile', methods=['POST'])
def admin_profile_update():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    ensure_upload_dirs()
    admin_id     = session['admin_id']
    name         = request.form['name']
    email        = request.form['email']
    new_password = request.form['password']
    new_image    = request.files['profile_image']

    conn      = get_db_connection()
    admin     = conn.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,)).fetchone()
    old_image = admin['profile_image']

    hashed = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()) if new_password else admin['password']

    if new_image and new_image.filename != "":
        new_filename = secure_filename(new_image.filename)
        new_image.save(os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], new_filename))
        if old_image:
            old_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], old_image)
            if os.path.exists(old_path):
                os.remove(old_path)
        final_image = new_filename
    else:
        final_image = old_image

    try:
        conn.execute("""
            UPDATE admin SET name=?, email=?, password=?, profile_image=? WHERE admin_id=?
        """, (name, email, hashed, final_image, admin_id))
        conn.commit()
        session['admin_name']  = name
        session['admin_email'] = email
        flash("Profile updated!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/admin/profile')


# =========================================================
# ADMIN — VIEW ALL ORDERS
# =========================================================
@app.route('/admin/orders')
def admin_orders():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn   = get_db_connection()
    orders = conn.execute("""
        SELECT o.*, u.name as user_name, u.email as user_email
        FROM orders o JOIN users u ON o.user_id = u.user_id
        ORDER BY o.created_at DESC
    """).fetchall()
    conn.close()
    return render_template("admin/admin_orders.html", orders=orders)


@app.route('/admin/order-details/<int:order_id>')
def admin_order_details(order_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn  = get_db_connection()
    order = conn.execute("""
        SELECT o.*, u.name as user_name, u.email as user_email, u.phone as user_phone
        FROM orders o JOIN users u ON o.user_id = u.user_id
        WHERE o.order_id = ?
    """, (order_id,)).fetchone()
    items = conn.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchall()
    conn.close()

    if not order:
        flash("Order not found!", "danger")
        return redirect('/admin/orders')

    return render_template("admin/admin_order_details.html", order=order, items=items)


# =========================================================
# USER REGISTRATION
# =========================================================
@app.route('/user-register', methods=['GET', 'POST'])
def user_register():
    if request.method == 'GET':
        return render_template("user/user_register.html")

    name     = request.form['name']
    email    = request.form['email']
    phone    = request.form.get('phone', '')
    password = request.form['password']

    conn     = get_db_connection()
    existing = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if existing:
        conn.close()
        flash("Email already registered!", "danger")
        return redirect('/user-register')

    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    try:
        conn.execute(
            "INSERT INTO users (name, email, phone, password) VALUES (?, ?, ?, ?)",
            (name, email, phone, hashed)
        )
        conn.commit()
        flash("Registration successful! Please login.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/user-login')


# =========================================================
# USER LOGIN
# =========================================================
@app.route('/user-login', methods=['GET', 'POST'])
def user_login():
    if request.method == 'GET':
        return render_template("user/user_login.html")

    email    = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    conn.close()

    if not user:
        flash("Email not found!", "danger")
        return redirect('/user-login')

    stored = user['password']
    if isinstance(stored, str):
        stored = stored.encode('utf-8')

    if not bcrypt.checkpw(password.encode('utf-8'), stored):
        flash("Incorrect password!", "danger")
        return redirect('/user-login')

    session['user_id']    = user['user_id']
    session['user_name']  = user['name']
    session['user_email'] = user['email']
    flash("Login successful!", "success")
    return redirect('/user-dashboard')


# =========================================================
# USER FORGOT PASSWORD
# =========================================================
@app.route('/user-forgot-password', methods=['GET', 'POST'])
def user_forgot_password():
    if request.method == 'GET':
        return render_template("user/user_forgot_password.html")

    email = request.form['email']
    conn  = get_db_connection()
    user  = conn.execute("SELECT user_id FROM users WHERE email=?", (email,)).fetchone()
    conn.close()

    if not user:
        flash("No account found with this email.", "danger")
        return redirect('/user-forgot-password')

    otp = random.randint(100000, 999999)
    session['reset_otp']  = otp
    session['reset_email'] = email
    session['reset_role']  = 'user'

    msg      = Message("SmartCart Password Reset OTP", sender=config.MAIL_USERNAME, recipients=[email])
    msg.body = f"Your OTP to reset your SmartCart password is: {otp}. Valid for 10 minutes."
    mail.send(msg)

    flash("OTP sent to your email!", "success")
    return redirect('/verify-reset-otp')


@app.route('/user-dashboard')
def user_dashboard():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')
    return render_template("user/user_home.html", user_name=session['user_name'])


@app.route('/user-logout')
def user_logout():
    session.pop('user_id', None)
    session.pop('user_name', None)
    session.pop('user_email', None)
    flash("Logged out!", "success")
    return redirect('/user-login')


# =========================================================
# USER PRODUCTS
# =========================================================
@app.route('/user/products')
def user_products():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    search          = request.args.get('search', '')
    category_filter = request.args.get('category', '')
    sort            = request.args.get('sort', '')

    conn       = get_db_connection()
    categories = conn.execute("SELECT DISTINCT category FROM products").fetchall()

    query  = "SELECT * FROM products WHERE 1=1"
    params = []
    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")
    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)
    if sort == 'low':
        query += " ORDER BY price ASC"
    elif sort == 'high':
        query += " ORDER BY price DESC"
    elif sort == 'name':
        query += " ORDER BY name ASC"

    products = conn.execute(query, params).fetchall()
    conn.close()

    return render_template("user/user_products.html", products=products, categories=categories)


@app.route('/user/product/<int:product_id>')
def user_product_details(product_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn    = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE product_id = ?", (product_id,)).fetchone()

    if not product:
        conn.close()
        flash("Product not found!", "danger")
        return redirect('/user/products')

    related = conn.execute(
        "SELECT * FROM products WHERE category=? AND product_id != ? LIMIT 4",
        (product['category'], product_id)
    ).fetchall()
    conn.close()

    return render_template("user/product_details.html", product=product, related=related)


# =========================================================
# CART
# =========================================================
@app.route('/user/add-to-cart/<int:product_id>')
def add_to_cart(product_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    if 'cart' not in session:
        session['cart'] = {}

    cart = session['cart']

    conn    = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE product_id=?", (product_id,)).fetchone()
    conn.close()

    if not product:
        flash("Product not found.", "danger")
        return redirect(request.referrer or '/user/products')

    pid = str(product_id)
    if pid in cart:
        cart[pid]['quantity'] += 1
    else:
        cart[pid] = {
            'name':     product['name'],
            'price':    float(product['price']),
            'image':    product['image'],
            'quantity': 1
        }

    session['cart'] = cart
    flash("Item added to cart!", "success")
    return redirect('/user/cart')


@app.route('/user/cart')
def view_cart():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    cart        = session.get('cart', {})
    grand_total = sum(item['price'] * item['quantity'] for item in cart.values())
    return render_template("user/cart.html", cart=cart, grand_total=grand_total)


@app.route('/user/cart/increase/<pid>')
def increase_quantity(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart[pid]['quantity'] += 1
    session['cart'] = cart
    return redirect('/user/cart')


@app.route('/user/cart/decrease/<pid>')
def decrease_quantity(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart[pid]['quantity'] -= 1
        if cart[pid]['quantity'] <= 0:
            cart.pop(pid)
    session['cart'] = cart
    return redirect('/user/cart')


@app.route('/user/cart/remove/<pid>')
def remove_from_cart(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart.pop(pid)
    session['cart'] = cart
    flash("Item removed!", "success")
    return redirect('/user/cart')


# =========================================================
# PAYMENT
# =========================================================
@app.route('/user/pay')
def user_pay():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})
    if not cart:
        flash("Cart is empty!", "danger")
        return redirect('/user/products')

    total_amount    = sum(item['price'] * item['quantity'] for item in cart.values())
    razorpay_amount = int(total_amount * 100)

    razorpay_order = razorpay_client.order.create({
        "amount":          razorpay_amount,
        "currency":        "INR",
        "payment_capture": "1"
    })
    session['razorpay_order_id'] = razorpay_order['id']

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],)).fetchone()
    conn.close()

    return render_template("user/payment.html",
        amount=total_amount,
        key_id=config.RAZORPAY_KEY_ID,
        order_id=razorpay_order['id'],
        user=user,
        cart=cart
    )


@app.route('/verify-payment', methods=['POST'])
def verify_payment():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    razorpay_payment_id = request.form.get('razorpay_payment_id')
    razorpay_order_id   = request.form.get('razorpay_order_id')
    razorpay_signature  = request.form.get('razorpay_signature')

    delivery_name    = request.form.get('delivery_name', '')
    delivery_phone   = request.form.get('delivery_phone', '')
    delivery_address = request.form.get('delivery_address', '')
    delivery_city    = request.form.get('delivery_city', '')
    delivery_state   = request.form.get('delivery_state', '')
    delivery_pincode = request.form.get('delivery_pincode', '')

    if not (razorpay_payment_id and razorpay_order_id and razorpay_signature):
        flash("Payment verification failed.", "danger")
        return redirect('/user/cart')

    payload = {
        'razorpay_order_id':   razorpay_order_id,
        'razorpay_payment_id': razorpay_payment_id,
        'razorpay_signature':  razorpay_signature
    }

    try:
        razorpay_client.utility.verify_payment_signature(payload)
    except Exception:
        flash("Payment verification failed. Contact support.", "danger")
        return redirect('/user/cart')

    user_id  = session['user_id']
    cart     = session.get('cart', {})

    if not cart:
        flash("Cart is empty!", "danger")
        return redirect('/user/products')

    total_amount = sum(item['price'] * item['quantity'] for item in cart.values())
    full_address = (
        f"{delivery_name}, {delivery_phone}, {delivery_address}, "
        f"{delivery_city}, {delivery_state} - {delivery_pincode}"
    )

    conn = get_db_connection()
    try:
        cursor = conn.execute("""
            INSERT INTO orders
            (user_id, razorpay_order_id, razorpay_payment_id, amount, payment_status, delivery_address)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_id, razorpay_order_id, razorpay_payment_id, total_amount, 'paid', full_address))

        order_db_id = cursor.lastrowid

        for pid_str, item in cart.items():
            product_id = int(pid_str)
            quantity   = item['quantity']

            product = conn.execute(
                "SELECT stock FROM products WHERE product_id=?", (product_id,)
            ).fetchone()

            if not product or product['stock'] < quantity:
                raise Exception(f"Insufficient stock for product ID {product_id}")

            conn.execute("""
                INSERT INTO order_items (order_id, product_id, product_name, quantity, price)
                VALUES (?, ?, ?, ?, ?)
            """, (order_db_id, product_id, item['name'], quantity, item['price']))

            conn.execute(
                "UPDATE products SET stock = stock - ? WHERE product_id = ?",
                (quantity, product_id)
            )

        conn.commit()
        session.pop('cart', None)
        session.pop('razorpay_order_id', None)
        flash("Payment successful! Order placed.", "success")
        return redirect(f"/user/order-success/{order_db_id}")

    except Exception as e:
        conn.rollback()
        app.logger.error("Order failed: %s\n%s", str(e), traceback.format_exc())
        flash(str(e), "danger")
        return redirect('/user/cart')

    finally:
        conn.close()


@app.route('/user/order-success/<int:order_db_id>')
def order_success(order_db_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn  = get_db_connection()
    order = conn.execute("""
        SELECT o.*, u.name as user_name, u.email as user_email, u.phone as user_phone
        FROM orders o JOIN users u ON o.user_id = u.user_id
        WHERE o.order_id=? AND o.user_id=?
    """, (order_db_id, session['user_id'])).fetchone()
    items = conn.execute("SELECT * FROM order_items WHERE order_id=?", (order_db_id,)).fetchall()
    conn.close()

    if not order:
        flash("Order not found.", "danger")
        return redirect('/user/products')

    return render_template("user/order_success.html", order=order, items=items)


@app.route('/user/my-orders')
def my_orders():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn   = get_db_connection()
    orders = conn.execute(
        "SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (session['user_id'],)
    ).fetchall()
    conn.close()
    return render_template("user/my_orders.html", orders=orders)


@app.route("/user/download-invoice/<int:order_id>")
def download_invoice(order_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn  = get_db_connection()
    order = conn.execute("""
        SELECT o.*, u.name as user_name, u.email as user_email, u.phone as user_phone
        FROM orders o JOIN users u ON o.user_id = u.user_id
        WHERE o.order_id=? AND o.user_id=?
    """, (order_id, session['user_id'])).fetchone()
    items = conn.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchall()
    conn.close()

    if not order:
        flash("Order not found.", "danger")
        return redirect('/user/my-orders')

    html = render_template("user/invoice.html", order=order, items=items)
    pdf  = generate_pdf(html)
    if not pdf:
        flash("Error generating PDF", "danger")
        return redirect('/user/my-orders')

    response = make_response(pdf.getvalue())
    response.headers['Content-Type']        = 'application/pdf'
    response.headers['Content-Disposition'] = f"attachment; filename=invoice_{order_id}.pdf"
    return response


# =========================================================
# USER PROFILE
# =========================================================
@app.route('/user/profile', methods=['GET'])
def user_profile():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],)).fetchone()
    conn.close()
    return render_template("user/user_profile.html", user=user)


@app.route('/user/profile', methods=['POST'])
def user_profile_update():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    name         = request.form['name']
    email        = request.form['email']
    phone        = request.form.get('phone', '')
    new_password = request.form.get('password', '')

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],)).fetchone()

    hashed = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()) if new_password else user['password']

    try:
        conn.execute("""
            UPDATE users SET name=?, email=?, phone=?, password=? WHERE user_id=?
        """, (name, email, phone, hashed, session['user_id']))
        conn.commit()
        session['user_name']  = name
        session['user_email'] = email
        flash("Profile updated!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect('/user/profile')


if __name__ == '__main__':
    ensure_upload_dirs()
    init_db()           # Creates all tables on first run
    app.run(debug=True)