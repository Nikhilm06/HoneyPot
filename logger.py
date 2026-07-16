import os
import json
import logging
import threading
import requests
from datetime import datetime

import config

# Global locks for thread-safe writing
json_log_lock = threading.Lock()
geoip_lock = threading.Lock()
geoip_cache = {}

def get_country(ip):
    """
    Fetches the country for a given IP address using a free GeoIP API.
    Handles localhost and internal IP ranges manually.
    """
    if ip == '127.0.0.1' or ip.startswith('192.168.') or ip.startswith('10.'):
        return "Local/Internal"
        
    with geoip_lock:
        if ip in geoip_cache:
            return geoip_cache[ip]
            
    try:
        # Use ip-api.com (free for non-commercial use)
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            country = data.get('country', 'Unknown')
            with geoip_lock:
                geoip_cache[ip] = country
            return country
    except Exception as e:
        logging.error(f"GeoIP lookup failed for {ip}: {e}")
        
    return "Unknown"

def rotate_if_needed(log_path):
    """
    Renames the log file to .old if it exceeds the maximum size defined in config.
    """
    if os.path.exists(log_path) and os.path.getsize(log_path) > config.MAX_LOG_SIZE:
        old_path = log_path + ".old"
        if os.path.exists(old_path):
            os.remove(old_path)
        os.rename(log_path, old_path)

def log_to_json(ip, port, event, data, threat_level="low", filename=config.JSON_CONNECTIONS_FILE):
    """
    Logs an event in a structured JSON format to the specified file.
    Ensures thread-safety and handles log rotation.
    """
    log_entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "country": get_country(ip),
        "port": port,
        "event": event,
        "data": data,
        "threat_level": threat_level
    }
    
    try:
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
        with json_log_lock:
            rotate_if_needed(log_path)
            with open(log_path, "a") as f:
                f.write(json.dumps(log_entry) + "\n")
    except Exception as e:
        logging.error(f"Failed to write to JSON log {filename}: {e}")

# Specialized aliases for better code readability
def log_connection(ip, port, status="established"):
    log_to_json(ip, port, "connection", status, threat_level="low", filename=config.JSON_CONNECTIONS_FILE)

def log_login(ip, port, input_data, status="attempted"):
    log_to_json(ip, port, "login", f"input: {input_data}", threat_level="medium", filename=config.JSON_LOGINS_FILE)

def log_alert(ip, port, alert_type, data):
    log_to_json(ip, port, "alert", data, threat_level="high", filename=config.JSON_ALERTS_FILE)

def log_interaction(ip, port, data):
    """
    Specifically logs user inputs/interactions to the interaction log file.
    """
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.INTERACTION_LOG_FILE)
        interaction_entry = f"[{timestamp}] IP: {ip} Port: {port} -> Input: {data}\n"
        # We can use the same lock or a simple append for text
        with open(log_path, "a") as f:
            f.write(interaction_entry)
    except Exception as e:
        logging.error(f"Failed to write to interaction log: {e}")

def log_connection_attempt(ip, port, filename=config.TEXT_LOG_FILE):
    """
    Logs a connection attempt in a human-readable text format.
    Used primarily for the dashboard and quick verification.
    """
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        country = get_country(ip)
        log_entry = f"[{timestamp}] IP: {ip} ({country}) Port: {port}\n"
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
        with open(log_path, "a") as f:
            f.write(log_entry)
    except Exception as e:
        logging.error(f"Failed to write connection log to {filename}: {e}")
