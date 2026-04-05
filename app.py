import os
import json
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, render_template, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
import urllib.parse
from dotenv import load_dotenv
from markupsafe import escape

load_dotenv()

import uuid
import concurrent.futures
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect
from api_clients import aggregate_threat_intelligence
from extensions import db, login_manager, migrate, limiter
from models import User, ScanHistory, CacheResult

app = Flask(__name__)
csrf = CSRFProtect(app)
executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
tasks_db = {}

app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URI', 'sqlite:///app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'super-secret-default-key')

db.init_app(app)
migrate.init_app(app, db)
login_manager.init_app(app)
limiter.init_app(app)

with app.app_context():
    db.create_all()

login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for('index'))
        flash('Invalid username or password')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if User.query.filter_by(username=username).first():
            flash('Username already exists')
        else:
            hashed_pw = generate_password_hash(password)
            new_user = User(username=username, password_hash=hashed_pw)
            db.session.add(new_user)
            db.session.commit()
            login_user(new_user)
            return redirect(url_for('index'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/api/history')
@login_required
def history():
    scans = ScanHistory.query.filter_by(user_id=current_user.id).order_by(ScanHistory.timestamp.desc()).limit(10).all()
    history_data = [
        {
            "url": s.url,
            "risk_level": s.risk_level,
            "score": s.score,
            "timestamp": s.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        } for s in scans
    ]
    return jsonify({"history": history_data})

@app.route('/api/check_url', methods=['POST'])
@csrf.exempt
@limiter.limit("10 per minute")
def api_check_url():
    try:
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({"status": "error", "message": "URL is required"}), 400
            
        url = data['url'].strip()

        cache_entry = CacheResult.query.filter_by(url=url).first()
        if cache_entry and cache_entry.timestamp > datetime.utcnow() - timedelta(hours=24):
            result = json.loads(cache_entry.result_json)
            result['cached'] = True
            return jsonify(result)
            
        user_id = current_user.id if current_user.is_authenticated else None
        task_id = str(uuid.uuid4())
        tasks_db[task_id] = {'state': 'PENDING'}
        
        def run_background_task(t_id, target_url, u_id):
            tasks_db[t_id] = {'state': 'PROGRESS', 'message': 'Querying threat intelligence APIs...'}
            with app.app_context():
                try:
                    res = aggregate_threat_intelligence(target_url)
                    
                    if res.get('status') == 'success':
                        c_entry = CacheResult.query.filter_by(url=target_url).first()
                        if c_entry:
                            c_entry.result_json = json.dumps(res)
                            c_entry.timestamp = datetime.utcnow()
                        else:
                            new_cache = CacheResult(url=target_url, result_json=json.dumps(res))
                            db.session.add(new_cache)
                            
                        scan_record = ScanHistory(
                            user_id=u_id,
                            url=target_url,
                            risk_level=res.get('risk_level', 'Unknown'),
                            score=res.get('score', 0)
                        )
                        scan_record.set_threat_indicators(res.get('threat_indicators', []))
                        db.session.add(scan_record)
                        db.session.commit()
                        
                    tasks_db[t_id] = {'state': 'SUCCESS', 'result': res}
                except Exception as ex:
                    import traceback
                    print(traceback.format_exc())
                    tasks_db[t_id] = {'state': 'ERROR', 'message': str(ex)}

        executor.submit(run_background_task, task_id, url, user_id)
        
        return jsonify({"status": "processing", "task_id": task_id}), 202
    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify({"status": "error", "message": f"Backend Error: {str(e)}", "trace": traceback.format_exc()}), 500

@app.route('/api/task_status/<task_id>')
def api_task_status(task_id):
    task = tasks_db.get(task_id)
    if not task:
        return jsonify({'status': 'error', 'message': 'Task not found'})
        
    if task['state'] == 'PENDING':
        response = {
            'status': 'processing',
            'message': 'Task is waiting in queue...'
        }
    elif task['state'] == 'PROGRESS':
        response = {
            'status': 'processing',
            'message': task.get('message', 'Processing...')
        }
    elif task['state'] == 'SUCCESS':
        response = task['result']
    else:
        response = {
            'status': 'error',
            'message': task.get('message', 'Failed background task')
        }
    return jsonify(response)

if __name__ == '__main__':
    app.run(debug=True, port=5001)
