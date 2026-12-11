import socket
import sys
import os
import threading
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding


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


def send_messages(client_socket, name, key):
    try:
        while True:

            message = input(f"{name}: ")

            encrypted_message = encrypt(message, key)

            print(f"Sent plaintext: {message}")
            print(f"Sent ciphertext: {encrypted_message}")

            client_socket.sendall(
                (encrypted_message + "\n").encode()
            )

            if message == "[stop chat]":
                break

    except (OSError, EOFError) as error:
        print(f"Chat ended: {error}")

    finally:
        try:
            client_socket.shutdown(socket.SHUT_WR)

        except OSError:
            pass


if len(sys.argv) != 3:
    print("Usage: python client.py <server_ip> <port>")
    sys.exit(1)


host = sys.argv[1]
port = int(sys.argv[2])

name = input("Enter your name: ").strip()

if not name:
    sys.exit("Name cannot be empty.")

# Generate random 128-bit AES key
key = os.urandom(16)

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    client_socket.connect((host, port))

    print("Connected to server.")

    with client_socket.makefile("rb") as reader:

        # Send client name in plaintext
        client_socket.sendall(
            (name + "\n").encode()
        )

        # Receive server's RSA public key
        data = reader.readline()

        if not data:
            raise ConnectionError("Server disconnected during key exchange.")

        public_key_pem = bytes.fromhex(data.decode().strip())

        # Load the RSA public key
        public_key = serialization.load_pem_public_key(
            public_key_pem,
            backend=default_backend()
        )

        print(f"Server public key:\n{public_key_pem.decode()}")

        # RSA padding
        oaep = rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )

        # Encrypt AES key using RSA public key
        encrypted_key = public_key.encrypt(key, oaep)

        # Send encrypted AES key
        client_socket.sendall(
            (encrypted_key.hex() + "\n").encode()
        )

        print(f"Encrypted AES key: {encrypted_key.hex()}")

        # Send messages in a separate thread
        threading.Thread(
            target=send_messages,
            args=(client_socket, name, key),
            daemon=True
        ).start()

        # Receive encrypted server messages
        while True:
            data = reader.readline()

            if not data:
                break

            encrypted_reply = data.decode().strip()
            reply = decrypt(encrypted_reply, key)

            print(f"\nReceived ciphertext: {encrypted_reply}")
            print(f"Received plaintext: {reply}")

            if reply == "[stop chat]":
                break

except (OSError, ValueError) as error:
    print(f"Connection error: {error}")

except KeyboardInterrupt:
    print("\nChat stopped.")

finally:
    client_socket.close()
    print("Connection closed.")