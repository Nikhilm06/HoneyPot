import socket
import threading
import logging
import sys
import os
import time
import random
from datetime import datetime

# Local imports
import config
from logger import log_connection, log_login, log_interaction, log_connection_attempt, log_to_json, get_country
from detector import ThreatDetector
import database

# Initialize database
database.init_db()

# Configure global logging
stdout_handler = logging.StreamHandler(sys.stdout)
file_handler = logging.FileHandler(config.SERVER_LOG_FILE)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[stdout_handler, file_handler]
)

class TCPServer:
    """
    A robust, multi-threaded honeypot server that simulates multiple 
    services while capturing telemetry and detecting threats.
    """
    
    def __init__(self, detector, host=config.HOST, port=8888, service_type='custom'):
        self.host = host
        self.port = port
        self.service_type = service_type
        self.detector = detector
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.connection_count = 0
        self.lock = threading.Lock()
        
        # Limit concurrent connections to prevent resource exhaustion
        self.semaphore = threading.Semaphore(config.MAX_CONCURRENT_PER_PORT)

    def handle_client(self, client_socket, address):
        """
        Processes an individual client connection based on its targeted port.
        Includes deceptive tactics like random latency and fake status messages.
        """
        ip, client_port = address
        
        # Prevent idle connections from hanging indefinitely
        client_socket.settimeout(config.IDLE_TIMEOUT)
        
        try:
            # Simulate network latency to appear more realistic
            delay = random.uniform(*config.LATENCY_RANGE)
            time.sleep(delay)

            with self.lock:
                self.connection_count += 1
                current_count = self.connection_count
                
            # Structured Telemetry
            log_connection(ip, self.port)
            log_connection_attempt(ip, client_port)
            
            # Real-time Threat Analysis
            threat_status = self.detector.check_threat(ip, self.port)
            if threat_status == "REJECT":
                return # Immediately close connection

            logging.info(f"[{current_count}] Port {self.port} targeted by {ip}:{client_port} (Latency: {delay:.2f}s)")
            
            # Service Simulation Logic
            if self.service_type == 'ssh':
                client_socket.sendall(config.SSH_BANNER.encode('utf-8'))
                data = client_socket.recv(1024)
                if data:
                    client_input = data.decode('utf-8', errors='ignore').strip()
                    log_to_json(ip, self.port, "ssh_banner_handshake", f"client_version: {client_input}", filename=config.JSON_CONNECTIONS_FILE)
                    log_interaction(ip, self.port, client_input)
            
            elif self.service_type == 'http':
                # Read dummy request
                client_socket.recv(1024)
                client_socket.sendall(config.HTTP_RESPONSE.encode('utf-8'))
                log_to_json(ip, self.port, "http_request", "response_sent", filename=config.JSON_CONNECTIONS_FILE)
            
            else: # Default: Custom EdTech Login Service
                client_socket.sendall(config.CUSTOM_WELCOME.encode('utf-8'))
                data = client_socket.recv(1024)
                if data:
                    client_input = data.decode('utf-8', errors='ignore').strip()
                    self.detector.report_login_attempt(ip, self.port)
                    log_login(ip, self.port, client_input)
                    log_interaction(ip, self.port, client_input)
                
                # Deception: Occasionally send a fake success message to keep attackers engaged
                if random.random() < config.SUCCESS_PROBABILITY:
                    client_socket.sendall(config.CUSTOM_SUCCESS.encode('utf-8'))
                    # Simulate a shell that "hangs" or times out
                    time.sleep(5)
                else:
                    client_socket.sendall(config.CUSTOM_FAILURE.encode('utf-8'))
            
            sys.stdout.flush()
        except socket.timeout:
            logging.warning(f"Connection timeout from {ip} on port {self.port}")
        except Exception as e:
            logging.error(f"Error handling connection from {ip} on port {self.port}: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
            # Free up connection slot
            self.semaphore.release()

    def run(self):
        """
        Binds the server and enters the main listener loop.
        """
        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(100) # Support high burst volume
            logging.info(f"Honeypot started on port {self.port} ({self.service_type})...")

            while True:
                try:
                    # Wait for an available connection slot
                    self.semaphore.acquire()
                    client_sock, address = self.server_socket.accept()
                    
                    # Offload to worker thread
                    threading.Thread(
                        target=self.handle_client,
                        args=(client_sock, address),
                        daemon=True
                    ).start()
                except socket.error as e:
                    logging.error(f"Networking error on port {self.port}: {e}")
                    self.semaphore.release()
                    time.sleep(1) # Panic back-off
                except Exception as e:
                    logging.error(f"Critical loop failure on port {self.port}: {e}")
                    self.semaphore.release()
                    
        except Exception as e:
            logging.error(f"Fatal error on port {self.port}: {e}")
        finally:
            self.server_socket.close()

if __name__ == "__main__":
    # Initialize a shared detector for global threat awareness
    shared_detector = ThreatDetector()
    
    threads = []
    for port, service in config.PORTS_CONFIG:
        server = TCPServer(detector=shared_detector, port=port, service_type=service)
        t = threading.Thread(target=server.run, daemon=True, name=f"Port_{port}_Listener")
        t.start()
        threads.append(t)
    
    try:
        # Keep main thread alive while workers are running
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Shutting down Distributed Honeypot...")
