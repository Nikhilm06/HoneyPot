import socket
import time

def simulate_scan(count=7):
    print(f"Starting simulation: {count} connections...")
    for i in range(count):
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect(('127.0.0.1', 8888))
            response = client.recv(1024).decode('utf-8')
            print(f"[{i+1}] Received: {response.strip()}")
            client.close()
        except Exception as e:
            print(f"[{i+1}] Connection failed: {e}")
        time.sleep(0.1) # Small delay to avoid overwhelming the OS, but fast enough to trigger the alert

if __name__ == "__main__":
    simulate_scan()
