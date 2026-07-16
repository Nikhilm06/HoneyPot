import requests
import logging
from datetime import datetime
import config

def send_telegram_alert(ip, attack_type, extra_info=""):
    """
    Sends a real-time notification to a Telegram bot.
    Fails gracefully if Telegram is disabled or credentials are missing.
    """
    if not config.TELEGRAM_ENABLED:
        return

    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    
    if token == "YOUR_BOT_TOKEN_HERE" or chat_id == "YOUR_CHAT_ID_HERE":
        logging.warning("Telegram alerts are enabled but credentials are not configured in config.py")
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    message = (
        f"🚨 *Honeypot Alert*\n\n"
        f"📍 *IP:* `{ip}`\n"
        f"⚠️ *Type:* {attack_type.upper()}\n"
        f"📅 *Time:* {timestamp}\n"
        f"ℹ️ *Info:* {extra_info}\n"
    )

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "Markdown"
    }

    try:
        response = requests.post(url, json=payload, timeout=5)
        if response.status_code != 200:
            logging.error(f"Telegram API error: {response.text}")
    except Exception as e:
        logging.error(f"Failed to send Telegram alert: {e}")
