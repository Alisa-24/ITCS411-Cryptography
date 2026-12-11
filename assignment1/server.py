import socket
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding


def encrypt(message, key):
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded_message = padder.update(message.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv),
                    backend=default_backend())

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_message) + encryptor.finalize()

    return (iv + ciphertext).hex()


def decrypt(encrypted_message, key):
    data = bytes.fromhex(encrypted_message)

    iv = data[:16]
    ciphertext = data[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv),
                    backend=default_backend())

    decryptor = cipher.decryptor()
    padded_message = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    message = unpadder.update(padded_message) + unpadder.finalize()

    return message.decode()


host = "0.0.0.0"
port = 9999

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((host, port))
server_socket.listen(5)

print(f"Server listening on port {port}...")

try:
    while True:
        client_socket, address = server_socket.accept()
        print(f"\nClient connected: {address}")

        try:
            with client_socket, client_socket.makefile("rb") as reader:

                # Receive client name and key in plaintext
                name = reader.readline().decode().strip()
                key = bytes.fromhex(reader.readline().decode().strip())

                if len(key) not in (16, 24, 32):
                    print("Invalid AES key.")
                    continue

                print(f"Client name: {name}")
                print(f"AES key: {key.hex()}")

                while True:
                    # Receive and decrypt client message
                    data = reader.readline()

                    if not data:
                        break

                    encrypted_message = data.decode().strip()
                    message = decrypt(encrypted_message, key)

                    print(f"\nReceived ciphertext: {encrypted_message}")
                    print(f"{name}: {message}")

                    if message == "[stop chat]":
                        break

                    # Encrypt and send server reply
                    reply = input("\nServer: ")
                    encrypted_reply = encrypt(reply, key)

                    client_socket.sendall(
                        (encrypted_reply + "\n").encode()
                    )

                    print(f"Sent ciphertext: {encrypted_reply}")
                    print(f"Sent plaintext: {reply}")

                    if reply == "[stop chat]":
                        break

        except (OSError, ValueError) as error:
            print(f"Connection error: {error}")

        print("\nClient disconnected.")
        print("Waiting for another client...")

except KeyboardInterrupt:
    print("\nServer stopped.")

finally:
    server_socket.close()