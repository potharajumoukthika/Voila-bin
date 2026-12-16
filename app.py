### `app.py`

```python
import sqlite3
import jwt
import datetime
from functools import wraps
from flask import Flask, render_template, request, jsonify, redirect, url_for, make_response
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = 'imsapp-jwt-secret-key-2026'
DB_NAME = 'database.db'

# --- Database Setup & Migration ---
def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_name TEXT NOT NULL,
            category TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            unit_price REAL NOT NULL
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            item_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (item_id) REFERENCES inventory (id)
        )''')
        
        # Seed default admin if missing
        c.execute("SELECT * FROM users WHERE username = 'admin'")
        if not c.fetchone():
            hashed_admin_pw = generate_password_hash('admin123')
            c.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
                      ('admin', 'admin@ims.com', hashed_admin_pw, 'admin'))
            
            # Seed initial store stock
            c.execute("INSERT INTO inventory (item_name, category, quantity, unit_price) VALUES (?, ?, ?, ?)",
                      ('Barcode Scanner', 'Electronics', 50, 45.00))
            c.execute("INSERT INTO inventory (item_name, category, quantity, unit_price) VALUES (?, ?, ?, ?)",
                      ('Thermal Printer', 'Electronics', 20, 120.00))
        conn.commit()

init_db()

# --- Auth Helpers & Decorators ---
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('token')
        if not token:
            if request.path.startswith('/api/'):
                return jsonify({'message': 'Token missing'}), 401
            return redirect(url_for('index_page'))
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = data
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            resp = make_response(redirect(url_for('index_page')))
            resp.delete_cookie('token')
            if request.path.startswith('/api/'):
                return jsonify({'message': 'Session expired'}), 401
            return resp
        return f(current_user, *args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(current_user, *args, **kwargs):
        if current_user.get('role') != 'admin':
            if request.path.startswith('/api/'):
                return jsonify({'message': 'Admin privilege required'}), 403
            return redirect(url_for('user_dashboard'))
        return f(current_user, *args, **kwargs)
    return decorated

# --- Page Routes ---
@app.route('/')
def index_page():
    return render_template('index.html')

@app.route('/admin')
@token_required
@admin_required
def admin_dashboard(current_user):
    return render_template('admin.html', user=current_user)

@app.route('/user')
@token_required
def user_dashboard(current_user):
    return render_template('user.html', user=current_user)

# --- Authentication APIs ---
@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    hashed_pw = generate_password_hash(data['password'])
    try:
        with sqlite3.connect(DB_NAME) as conn:
            c = conn.cursor()
            c.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, 'user')",
                      (data['username'], data['email'], hashed_pw))
            conn.commit()
        return jsonify({'message': 'Registration successful'}), 201
    except sqlite3.IntegrityError:
        return jsonify({'message': 'Username or Email already exists'}), 400

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE email = ?", (data['email'],))
        user = c.fetchone()

    if user and check_password_hash(user['password'], data['password']):
        token = jwt.encode({
            'user_id': user['id'],
            'username': user['username'],
            'email': user['email'],
            'role': user['role'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=2)
        }, app.config['SECRET_KEY'], algorithm="HS256")

        resp = make_response(jsonify({'message': 'Login successful', 'role': user['role']}))
        resp.set_cookie('token', token, httponly=True, samesite='Lax')
        return resp
    return jsonify({'message': 'Invalid email or password'}), 401

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    resp = make_response(jsonify({'message': 'Logged out'}))
    resp.delete_cookie('token')
    return resp

@app.route('/api/auth/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    hashed_pw = generate_password_hash(data['new_password'])
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute("UPDATE users SET password = ? WHERE email = ?", (hashed_pw, data['email']))
        if c.rowcount == 0:
            return jsonify({'message': 'Email address not found'}), 404
        conn.commit()
    return jsonify({'message': 'Password reset successfully'}), 200

# --- Admin APIs (User & Inventory Management) ---
@app.route('/api/admin/users', methods=['GET', 'DELETE'])
@token_required
@admin_required
def manage_users(current_user):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        if request.method == 'GET':
            c.execute("SELECT id, username, email, role FROM users")
            users = [dict(row) for row in c.fetchall()]
            return jsonify(users)
        elif request.method == 'DELETE':
            user_id = request.args.get('id')
            c.execute("DELETE FROM users WHERE id = ? AND role != 'admin'", (user_id,))
            conn.commit()
            return jsonify({'message': 'User deleted'})

@app.route('/api/admin/inventory', methods=['GET', 'POST', 'PUT', 'DELETE'])
@token_required
@admin_required
def manage_inventory(current_user):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        if request.method == 'GET':
            c.execute("SELECT * FROM inventory")
            return jsonify([dict(row) for row in c.fetchall()])
        elif request.method == 'POST':
            d = request.get_json()
            c.execute("INSERT INTO inventory (item_name, category, quantity, unit_price) VALUES (?, ?, ?, ?)",
                      (d['item_name'], d['category'], d['quantity'], d['unit_price']))
            conn.commit()
            return jsonify({'message': 'Item added'}), 201
        elif request.method == 'PUT':
            d = request.get_json()
            c.execute("UPDATE inventory SET item_name=?, category=?, quantity=?, unit_price=? WHERE id=?",
                      (d['item_name'], d['category'], d['quantity'], d['unit_price'], d['id']))
            conn.commit()
            return jsonify({'message': 'Item updated'})
        elif request.method == 'DELETE':
            item_id = request.args.get('id')
            c.execute("DELETE FROM inventory WHERE id=?", (item_id,))
            conn.commit()
            return jsonify({'message': 'Item deleted'})

# --- User & Order APIs ---
@app.route('/api/user/profile', methods=['GET', 'PUT'])
@token_required
def user_profile(current_user):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        if request.method == 'GET':
            c.execute("SELECT id, username, email FROM users WHERE id=?", (current_user['user_id'],))
            return jsonify(dict(c.fetchone()))
        elif request.method == 'PUT':
            d = request.get_json()
            c.execute("UPDATE users SET username=?, email=? WHERE id=?", (d['username'], d['email'], current_user['user_id']))
            conn.commit()
            return jsonify({'message': 'Profile updated'})

@app.route('/api/orders', methods=['GET', 'POST', 'PUT', 'DELETE'])
@token_required
def manage_orders(current_user):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        if request.method == 'GET':
            if current_user['role'] == 'admin':
                c.execute('''SELECT orders.id, users.username, inventory.item_name, orders.quantity, orders.status, orders.created_at 
                             FROM orders JOIN users ON orders.user_id = users.id 
                             JOIN inventory ON orders.item_id = inventory.id''')
            else:
                c.execute('''SELECT orders.id, inventory.item_name, orders.quantity, orders.status, orders.created_at 
                             FROM orders JOIN inventory ON orders.item_id = inventory.id 
                             WHERE orders.user_id = ?''', (current_user['user_id'],))
            return jsonify([dict(row) for row in c.fetchall()])
        
        elif request.method == 'POST':
            d = request.get_json()
            c.execute("SELECT quantity FROM inventory WHERE id=?", (d['item_id'],))
            item = c.fetchone()
            if not item or item['quantity'] < int(d['quantity']):
                return jsonify({'message': 'Insufficient inventory stock'}), 400
            
            c.execute("INSERT INTO orders (user_id, item_id, quantity) VALUES (?, ?, ?)",
                      (current_user['user_id'], d['item_id'], d['quantity']))
            c.execute("UPDATE inventory SET quantity = quantity - ? WHERE id = ?", (d['quantity'], d['item_id']))
            conn.commit()
            return jsonify({'message': 'Order placed successfully'}), 201

        elif request.method == 'PUT':
            d = request.get_json()
            c.execute("UPDATE orders SET status=? WHERE id=?", (d['status'], d['id']))
            conn.commit()
            return jsonify({'message': 'Order status updated'})

        elif request.method == 'DELETE':
            order_id = request.args.get('id')
            c.execute("SELECT item_id, quantity, status FROM orders WHERE id=? AND user_id=?", (order_id, current_user['user_id']))
            order = c.fetchone()
            if not order:
                return jsonify({'message': 'Order not found or access denied'}), 404
            if order['status'] != 'Pending':
                return jsonify({'message': 'Can only cancel pending orders'}), 400
            
            c.execute("UPDATE inventory SET quantity = quantity + ? WHERE id = ?", (order['quantity'], order['item_id']))
            c.execute("DELETE FROM orders WHERE id=?", (order_id,))
            conn.commit()
            return jsonify({'message': 'Order cancelled'})

if __name__ == '__main__':
    app.run(debug=True, port=5000)

```

---

### `templates/index.html`

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IMSapp - Inventory System</title>
    <link href="h                                         
     rel="stylesheet">
    <style>
        body { ba
        
