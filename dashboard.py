from flask import Flask, render_template, jsonify, request, abort
from functools import wraps
import os
import database
import config

app = Flask(__name__)

# Constants for file paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_FILE = os.path.join(BASE_DIR, config.TEXT_LOG_FILE)

def check_api_key(f):
    """
    Decorator to secure API endpoints using an X-API-Key header.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not config.API_ENABLED:
            abort(404)
        api_key = request.headers.get('X-API-Key')
        if api_key != config.API_KEY:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated_function

def parse_txt_logs():
    """
    Parses the legacy text log file and returns structured connection data.
    """
    logs = []
    if os.path.exists(LOGS_FILE):
        with open(LOGS_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if line and "IP:" in line:
                    try:
                        # Extract basic parts from "[TIME] IP: ADDR (COUNTRY) Port: PORT"
                        time_part = line.split("]")[0].replace("[", "")
                        ip_port_part = line.split("IP: ")[1]
                        ip_addr = ip_port_part.split(" ")[0]
                        port_num = line.split("Port: ")[1]
                        logs.append({
                            "time": time_part,
                            "ip": ip_addr,
                            "port": port_num
                        })
                    except:
                        continue
    return logs[::-1][:50]

def get_recent_attacks():
    """
    Fetches the latest 10 security alerts from the database.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    try:
        with database.db_lock:
            conn = database.sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT timestamp, ip, port, threat_score, attack_type FROM attack_logs ORDER BY id DESC LIMIT 10')
            rows = cursor.fetchall()
            conn.close()
            return rows
    except:
        return []

# --- Web UI Routes ---

@app.route('/')
def index():
    """
    Main dashboard view utilizing SQLite for stats.
    """
    stats = database.get_stats()
    attackers = database.get_attackers() # (ip, score, country)
    timeline = database.get_timeline_stats() # (hour, count)
    live_logs = parse_txt_logs()
    recent_attacks = get_recent_attacks()
    
    chart_labels = [row[0] for row in timeline]
    chart_data = [row[1] for row in timeline]
    
    ip_labels = [row[0] for row in attackers[:5]]
    ip_data = [row[1] for row in attackers[:5]]
    
    return render_template('index.html', 
                           logs=live_logs, 
                           recent_attacks=recent_attacks,
                           total_connections=stats['total_logs'], 
                           unique_ips=stats['unique_ips'], 
                           max_threat_score=stats['max_score'],
                           attackers=attackers[:10],
                           chart_labels=chart_labels,
                           chart_data=chart_data,
                           ip_labels=ip_labels,
                           ip_data=ip_data)

# --- REST API Endpoints ---

@app.route('/api/stats', methods=['GET'])
@check_api_key
def api_stats():
    """
    Returns high-level honeypot statistics as JSON.
    """
    return jsonify(database.get_stats())

@app.route('/api/attackers', methods=['GET'])
@check_api_key
def api_attackers():
    """
    Returns the list of top attackers as JSON.
    """
    attackers = database.get_attackers()
    result = []
    for ip, score, country in attackers:
        result.append({"ip": ip, "threat_score": score, "country": country})
    return jsonify(result)

@app.route('/api/logs', methods=['GET'])
@check_api_key
def api_logs():
    """
    Returns the latest 50 logs as JSON.
    """
    logs = parse_txt_logs()
    return jsonify({"logs": logs})

if __name__ == '__main__':
    # Start the Flask dashboard and API
    app.run(debug=True, port=5000)
