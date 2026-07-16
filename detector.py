import os
import logging
import threading
from datetime import datetime
import config
from logger import log_alert, get_country
import database
import notifier

class ThreatDetector:
    """
    Handles threat detection for the honeypot, tracking frequency of
    connections to identify potential port scanners or DoS attempts.
    """
    
    def __init__(self, threshold=config.THREAT_THRESHOLD, window=config.THREAT_WINDOW):
        self.threshold = threshold
        self.window = window
        self.ip_activity = {}
        self.lock = threading.Lock()
        self.suspicious_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), config.SUSPICIOUS_LOG_FILE)

    def check_threat(self, ip, port):
        """
        Calculates threat level and returns True if malicious activity is detected.
        Uses dynamic scoring based on connection volume, port variety, and login attempts.
        """
        now = datetime.now()
        with self.lock:
            if ip not in self.ip_activity:
                self.ip_activity[ip] = {
                    'count': 0,
                    'login_attempts': 0,
                    'timestamps': [],
                    'ports_accessed': set(),
                    'malicious': False
                }
            
            activity = self.ip_activity[ip]
            activity['count'] += 1
            activity['timestamps'].append(now)
            activity['ports_accessed'].add(port)
            
            # Prune old timestamps
            activity['timestamps'] = [ts for ts in activity['timestamps'] 
                                      if (now - ts).total_seconds() <= self.window]

            # Dynamic Threat Scoring
            score = (len(activity['timestamps']) * config.SCORE_CONNECTION)
            
            if len(activity['ports_accessed']) > 1:
                score += config.SCORE_MULTI_PORT
            
            score += (activity['login_attempts'] * config.SCORE_LOGIN_ATTEMPT)

            # 0. Global per-IP limit
            if activity['count'] > config.MAX_CONNS_PER_IP:
                logging.warning(f"REJECT: {ip} reached max connections ({config.MAX_CONNS_PER_IP})")
                log_alert(ip, port, "reject_connection", f"Total count: {activity['count']}")
                return "REJECT"

            # 1. Rate Limiting Check (Too many connections overall)
            if len(activity['timestamps']) > self.threshold:
                logging.warning(f"RATE LIMIT: {ip} exceeded connection threshold.")
                log_alert(ip, port, "rate_limit_exceeded", f"Activity count: {len(activity['timestamps'])}")
                database.insert_log(ip, port, score, "rate_limit", get_country(ip))

            # 2. Port Scanning Detection (Multiple unique ports)
            if len(activity['ports_accessed']) > 1:
                logging.warning(f"PORT SCAN: {ip} is probing multiple ports: {list(activity['ports_accessed'])}")
                log_alert(ip, port, "port_scan_detected", f"Ports: {list(activity['ports_accessed'])}")
                database.insert_log(ip, port, score, "port_scan", get_country(ip))

            # 3. Brute Force Detection (Repeated login attempts)
            if activity['login_attempts'] >= 3:
                logging.warning(f"BRUTE FORCE: {ip} is attempting multiple logins.")
                log_alert(ip, port, "brute_force_detected", f"Login attempts: {activity['login_attempts']}")
                database.insert_log(ip, port, score, "brute_force", get_country(ip))
                notifier.send_telegram_alert(ip, "brute_force", f"Attempts: {activity['login_attempts']}")

            # Mark as Malicious if score threshold exceeded
            if score >= config.MALICIOUS_THRESHOLD and not activity['malicious']:
                activity['malicious'] = True
                logging.error(f"CRITICAL: IP {ip} marked as MALICIOUS. Score: {score}")
                log_alert(ip, port, "malicious_ip_detected", f"Threat Score: {score}")
                database.insert_log(ip, port, score, "malicious_actor", get_country(ip))
                notifier.send_telegram_alert(ip, "malicious_detected", f"Threat Score: {score}")
                
                try:
                    with open(self.suspicious_file, "a") as f:
                        f.write(f"{ip} [MALICIOUS]\n")
                except Exception as e:
                    logging.error(f"Failed to record malicious IP: {e}")

            return activity['malicious']
        return False


    def report_login_attempt(self, ip, port):
        """
        Increments login attempt count to increase the threat score.
        """
        with self.lock:
            if ip in self.ip_activity:
                self.ip_activity[ip]['login_attempts'] += 1


