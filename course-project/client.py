import socket
import ssl
import sys
from pathlib import Path

if len(sys.argv) != 3:
    sys.exit("Usage: python client.py <server_ip> <port>")

host = sys.argv[1]
try:
    port = int(sys.argv[2])
    if not 1 <= port <= 65535:
        raise ValueError
except ValueError:
    sys.exit("Port must be an integer from 1 to 65535.")

folder = Path(__file__).resolve().parent

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    # Trust the server certificate before connecting. PROTOCOL_TLS_CLIENT
    # enables certificate and hostname verification by default.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=folder / "server.crt")

    # Step 1: TCP connection
    client_socket.connect((host, port))
    print("TCP connection established.")

    # Steps 2-4: Receive and verify certificate, complete TLS handshake
    secure_socket = context.wrap_socket(client_socket, server_hostname=host)

    with secure_socket:
        certificate = secure_socket.getpeercert()
        print("Certificate verified successfully.")
        print("Valid from:", certificate["notBefore"])
        print("Valid until:", certificate["notAfter"])
        print("TLS version:", secure_socket.version())
        print("Cipher suite:", secure_socket.cipher()[0])

        # Step 5: Exchange encrypted chat messages through TLS
        with secure_socket.makefile("rb") as reader:
            while True:
                message = input("Client: ")
                secure_socket.sendall((message + "\n").encode())

                if message == "[stop chat]":
                    break

                data = reader.readline()
                if not data:
                    break

                reply = data.decode().rstrip("\n")
                print(f"Server: {reply}")

                if reply == "[stop chat]":
                    break

        # Step 6: Gracefully close TLS connection
        secure_socket.settimeout(5)
        raw_socket = secure_socket.unwrap()
        raw_socket.close()
        print("TLS connection closed gracefully.")

except ssl.SSLCertVerificationError as error:
    print("Certificate verification failed. Connection rejected.")
    print("Reason:", error.verify_message)
    sys.exit(1)

except (OSError, UnicodeError) as error:
    print(f"Connection error: {error}")
    sys.exit(1)

except (KeyboardInterrupt, EOFError):
    print("\nChat stopped.")

finally:
    client_socket.close()
    print("Connection closed.")
