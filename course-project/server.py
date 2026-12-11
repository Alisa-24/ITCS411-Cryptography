import socket
import ssl
from pathlib import Path

host = "0.0.0.0"
port = 9999
folder = Path(__file__).resolve().parent

# Load the server certificate and private key
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(folder / "server.crt", folder / "server.key")

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
else:
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_socket.bind((host, port))
server_socket.listen(5)

print(f"Server listening on port {port}...")

try:
    while True:
        client_socket, address = server_socket.accept()
        print(f"\nClient connected: {address}")

        try:
            # Complete TLS handshake and present the certificate
            secure_socket = context.wrap_socket(client_socket, server_side=True)

            with secure_socket:
                print("TLS handshake successful.")
                print("TLS version:", secure_socket.version())
                print("Cipher suite:", secure_socket.cipher()[0])

                # Read complete newline-delimited messages
                with secure_socket.makefile("rb") as reader:
                    while True:
                        data = reader.readline()
                        if not data:
                            break

                        message = data.decode().rstrip("\n")
                        print(f"Client: {message}")

                        if message == "[stop chat]":
                            break

                        reply = input("Server: ")
                        secure_socket.sendall((reply + "\n").encode())

                        if reply == "[stop chat]":
                            break

                # Exchange TLS close_notify and close TCP connection
                secure_socket.settimeout(5)
                raw_socket = secure_socket.unwrap()
                raw_socket.close()
                print("TLS connection closed gracefully.")

        except (OSError, UnicodeError) as error:
            print(f"Connection error: {error}")

        finally:
            client_socket.close()
            print("Client disconnected.")

except (KeyboardInterrupt, EOFError):
    print("\nServer stopped.")

finally:
    server_socket.close()
