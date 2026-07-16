# Honeypot Configuration Settings

# Network Interface
HOST = '0.0.0.0'

# Services and Ports to simulate
# (Port, Service Type)
PORTS_CONFIG = [
    (8888, 'custom'),
    (22, 'ssh'),
    (80, 'http')
]

# Robustness and Safety
MAX_CONCURRENT_PER_PORT = 50
MAX_CONNS_PER_IP = 20  # Total lifetime connections allowed per IP
IDLE_TIMEOUT = 10  # Seconds before an inactive connection is closed

# Realism and Deception
LATENCY_RANGE = (0.5, 2.5)  # Random delay in seconds
SUCCESS_PROBABILITY = 0.05  # 5% chance to send a fake "Success" message

# Attack Detection
THREAT_THRESHOLD = 5  # Connections per window for basic alert
THREAT_WINDOW = 60     # Seconds
MALICIOUS_THRESHOLD = 20 # Score required to be marked malicious

# Threat Scoring Weights
SCORE_CONNECTION = 2
SCORE_MULTI_PORT = 5
SCORE_LOGIN_ATTEMPT = 5

# Telegram Notifications
TELEGRAM_ENABLED = False  # Set to True once credentials are added
TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN_HERE"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID_HERE"

# API Security
API_ENABLED = True
API_KEY = "honeypot_secret_key_2026"

# File Paths
TEXT_LOG_FILE = "logs.txt"
JSON_CONNECTIONS_FILE = "connections.json"
JSON_LOGINS_FILE = "logins.json"
JSON_ALERTS_FILE = "alerts.json"
DB_FILE = "honeypot.db"
INTERACTION_LOG_FILE = "interactions.txt"
SUSPICIOUS_LOG_FILE = "suspicious.txt"
SERVER_LOG_FILE = "server.log"

# Log Rotation
MAX_LOG_SIZE = 5 * 1024 * 1024  # 5MB

# Simulated Service Responses
SSH_BANNER = "SSH-2.0-OpenSSH_7.4\r\n"

HTTP_RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "Server: Apache/2.4.41 (Ubuntu)\r\n"
    "Content-Type: text/html; charset=UTF-8\r\n"
    "Content-Length: 45\r\n"
    "Connection: close\r\n"
    "\r\n"
    "<html><body><h1>It works!</h1></body></html>"
)

CUSTOM_WELCOME = "Welcome to EdTech Secure Server\nUsername: "
CUSTOM_FAILURE = "Invalid credentials\n"
CUSTOM_SUCCESS = "Authentication successful. Loading user shell...\n"
