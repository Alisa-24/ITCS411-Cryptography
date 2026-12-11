import socket
import os
import threading
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as rsa_padding


def encrypt(message, key):
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(message.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv),
                    backend=default_backend())

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return (iv + ciphertext).hex()


def decrypt(encrypted_message, key):
    data = bytes.fromhex(encrypted_message)

    iv = data[:16]
    ciphertext = data[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv),
                    backend=default_backend())

    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    message = unpadder.update(padded) + unpadder.finalize()

    return message.decode()


# Generate RSA key pair
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)

public_key = private_key.public_key()

# Convert public key to PEM format
public_key_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# RSA padding
oaep = rsa_padding.OAEP(
    mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)

# Store connected clients and their AES keys
clients = {}
lock = threading.Lock()


def handle_client(client_socket, client_id):
    try:
        with client_socket, client_socket.makefile("rb") as reader:

            # Receive client name
            name = reader.readline().decode().strip()

            if not name:
                return

            # Send RSA public key
            client_socket.sendall(
                (public_key_pem.hex() + "\n").encode()
            )

            print(f"\nPublic key sent to {name}:\n{public_key_pem.decode()}")

            # Receive RSA-encrypted AES key
            data = reader.readline()

            if not data:
                return

            encrypted_key = bytes.fromhex(data.decode().strip())

            print(f"Encrypted AES key from {name}: {encrypted_key.hex()}")

            # Decrypt AES key using RSA private key
            key = private_key.decrypt(encrypted_key, oaep)

            if len(key) not in (16, 24, 32):
                raise ValueError("Invalid AES key")

            # Store the client's socket, name and AES key
            with lock:
                clients[client_id] = (client_socket, name, key)

            print(f"Client {client_id} ({name}) ready.")

            # Receive encrypted chat messages
            while True:
                data = reader.readline()

                if not data:
                    break

                encrypted_message = data.decode().strip()
                message = decrypt(encrypted_message, key)

                print(f"\nClient {client_id} ({name}) ciphertext: {encrypted_message}")
                print(f"Client {client_id} ({name}) plaintext: {message}")

                if message == "[stop chat]":
                    break

    except (OSError, ValueError) as error:
        print(f"Client {client_id} error: {error}")

    finally:
        with lock:
            clients.pop(client_id, None)

        print(f"Client {client_id} disconnected.")


def accept_clients():
    client_id = 0

    while True:
        try:
            client_socket, address = server_socket.accept()

        except OSError:
            break

        client_id += 1

        print(f"\nClient {client_id} connected: {address}")

        # Create a separate thread for each client
        threading.Thread(
            target=handle_client,
            args=(client_socket, client_id),
            daemon=True
        ).start()


host = "0.0.0.0"
port = 9999

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((host, port))
server_socket.listen(5)

print(f"Server listening on port {port}...")

# Accept clients in a background thread
threading.Thread(
    target=accept_clients,
    daemon=True
).start()

print("To reply, enter the client ID followed by the message (e.g. 1 Hello).")

try:
    while True:

        command = input("Server: ").split(maxsplit=1)

        if len(command) != 2 or not command[0].isdigit():
            print("Enter a client ID followed by a message.")
            continue

        client_id = int(command[0])
        reply = command[1]

        # Get the corresponding client's information
        with lock:
            client = clients.get(client_id)

        if client is None:
            print("Client not connected or key exchange incomplete.")
            continue

        client_socket, name, key = client

        # Encrypt using the corresponding client's AES key
        encrypted_reply = encrypt(reply, key)

        try:
            client_socket.sendall(
                (encrypted_reply + "\n").encode()
            )

            print(f"Sent ciphertext to {name}: {encrypted_reply}")
            print(f"Sent plaintext to {name}: {reply}")

            if reply == "[stop chat]":
                client_socket.shutdown(socket.SHUT_RDWR)

        except OSError as error:
            print(f"Client {client_id} connection error: {error}")

except (KeyboardInterrupt, EOFError):
    print("\nServer stopped.")

finally:
    server_socket.close()

    with lock:
        connected = list(clients.values())

    for client_socket, name, key in connected:
        try:
            client_socket.shutdown(socket.SHUT_RDWR)

        except OSError:
            pass

        client_socket.close()