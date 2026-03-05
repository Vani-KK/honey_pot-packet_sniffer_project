from flask import Flask, request, render_template, redirect, url_for, session
from datetime import datetime
from threading import Thread
from packet_sniffer import start_sniffer
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Show this to everyone (fake login)
@app.route('/')
def fake_login_page():
    return render_template('fake_login.html')

# Fake login form POST (traps attacker)
@app.route('/login', methods=['POST'])
def trap_login():
    username = request.form['username']
    password = request.form['password']
    ip = request.remote_addr
    timestamp = datetime.now()

    with open('honeypot_logs.txt', 'a') as f:
        f.write(f"[Honeypot Attempt] Username: {username}, Password: {password}, IP: {ip}, Time: {timestamp}\n")

    return "Access Denied. This incident has been logged."

# Real admin login page
@app.route('/admin', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # Use a real admin credential
        if username == 'admin' and password == 'admin123':
            session['admin'] = True
            return redirect(url_for('dashboard'))
        else:
            return "Invalid admin credentials."

    return render_template('admin_login.html')

# Dashboard to view logs
@app.route('/dashboard')
def dashboard():
    if not session.get('admin'):
        return redirect(url_for('admin_login'))

    with open('honeypot_logs.txt', 'r') as f1:
        honeypot_logs = f1.readlines()

    with open('sniffer_logs.txt', 'r') as f2:
        sniffer_logs = f2.readlines()

    return render_template('dashboard.html', honeypot_logs=honeypot_logs, sniffer_logs=sniffer_logs)

# Start sniffer in background thread
def run_sniffer():
    thread = Thread(target=start_sniffer)
    thread.daemon = True
    thread.start()

if __name__ == "__main__":
    run_sniffer()
    app.run(host='0.0.0.0', port=5000)
