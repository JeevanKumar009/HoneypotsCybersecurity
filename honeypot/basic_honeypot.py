# honeypot/basic_honeypot.py
import socket
import threading
import logging

class BasicHoneypot:
    def __init__(self, host='192.168.0.6', port=9999):
    # def __init__(self, host='0.0.0.0', port=9999):
        
        self.host = host
        self.port = port

    def start_honeypot(self):
        logging.info(f"[HONEYPOT] Starting on {self.host}:{self.port}")
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        logging.info("[HONEYPOT] Listening for connections...")

        while True:
            client_socket, addr = server_socket.accept()
            logging.warning(f"[HONEYPOT] Connection from {addr}")
            threading.Thread(target=self.handle_client, args=(client_socket, addr)).start()

    def handle_client(self, client_socket, addr):
        try:
            client_socket.send(b"Welcome to secure server. Actions are monitored.\n")
            data = client_socket.recv(1024)
            if data:
                logging.info(f"[HONEYPOT] Data received from {addr}: {data.decode('utf-8')}")
        except Exception as e:
            logging.error(f"[HONEYPOT] Error with client {addr}: {e}")
        finally:
            client_socket.close()
