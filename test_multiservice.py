import socket

def test_port(port, name, send_data=None):
    print(f"\n--- Testing {name} on port {port} ---")
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(2)
        client.connect(('127.0.0.1', port))
        
        # Handle SSH Banner
        if port == 22:
            banner = client.recv(1024).decode('utf-8')
            print(f"Service Banner: {banner.strip()}")
            client.sendall(b"SSH-2.0-TestClient\r\n")
        
        # Handle HTTP
        elif port == 80:
            client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            response = client.recv(1024).decode('utf-8')
            print(f"Server Response Header:\n{response.splitlines()[0]}")
        
        # Handle Custom
        else:
            welcome = client.recv(1024).decode('utf-8')
            print(f"Server says: {welcome.strip()}")
            client.sendall(b"attacker_user\n")
            result = client.recv(1024).decode('utf-8')
            print(f"Result: {result.strip()}")
            
        client.close()
    except Exception as e:
        print(f"Failed to connect to {name} on port {port}: {e}")

if __name__ == "__main__":
    test_port(8888, "Custom Service")
    test_port(22, "SSH Service")
    test_port(80, "HTTP Service")
