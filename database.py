import sqlite3
import threading
import os
import logging
from datetime import datetime

import config

# Database lock for thread-safe concurrent writes
db_lock = threading.Lock()

def init_db():
    """
    Initializes the SQLite database and creates the necessary tables.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    with db_lock:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS attack_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                ip TEXT,
                port INTEGER,
                threat_score INTEGER,
                attack_type TEXT,
                country TEXT
            )
        ''')
        conn.commit()
        conn.close()

def insert_log(ip, port, threat_score, attack_type, country="Unknown"):
    """
    Inserts a new attack event into the database.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    try:
        with db_lock:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO attack_logs (timestamp, ip, port, threat_score, attack_type, country)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (timestamp, ip, port, threat_score, attack_type, country))
            conn.commit()
            conn.close()
    except Exception as e:
        logging.error(f"Database insertion failed: {e}")

def get_attackers():
    """
    Returns a list of all IPs and their highest threat scores.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    try:
        with db_lock:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT ip, MAX(threat_score), country 
                FROM attack_logs 
                GROUP BY ip 
                ORDER BY MAX(threat_score) DESC
            ''')
            rows = cursor.fetchall()
            conn.close()
            return rows
    except Exception as e:
        logging.error(f"Database query failed (get_attackers): {e}")
        return []

def get_stats():
    """
    Returns high-level statistics: total logs, unique IPs, and max score.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    try:
        with db_lock:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*), COUNT(DISTINCT ip), MAX(threat_score) FROM attack_logs')
            stats = cursor.fetchone()
            conn.close()
            return {
                "total_logs": stats[0],
                "unique_ips": stats[1],
                "max_score": stats[2] or 0
            }
    except Exception as e:
        logging.error(f"Database query failed (get_stats): {e}")
        return {"total_logs": 0, "unique_ips": 0, "max_score": 0}

def get_timeline_stats():
    """
    Returns attack counts grouped by hour for the last 24 hours.
    """
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.DB_FILE)
    try:
        with db_lock:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT strftime('%H:00', timestamp) as hour, COUNT(*) 
                FROM attack_logs 
                WHERE timestamp > datetime('now', '-1 day')
                GROUP BY hour 
                ORDER BY hour ASC
            ''')
            rows = cursor.fetchall()
            conn.close()
            return rows
    except Exception as e:
        logging.error(f"Database query failed (get_timeline_stats): {e}")
        return []
