import socket
import time

def test_connection():
    try:
        # Connect to the server
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(('127.0.0.1', 8888))
        
        # Receive the welcome message
        welcome = client.recv(1024).decode('utf-8')
        print(f"Server response:\n{welcome}", end='')
        
        # Send a fake username
        username = "admin_user\n"
        client.sendall(username.encode('utf-8'))
        
        # Receive the result
        result = client.recv(1024).decode('utf-8')
        print(f"Result: {result.strip()}")
        
        client.close()
    except ConnectionRefusedError:
        print("Error: Could not connect to server. Is it running?")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    test_connection()
