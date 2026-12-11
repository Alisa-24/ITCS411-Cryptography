import socket
import sys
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


if len(sys.argv) != 3:
    print("Usage: python client.py <server_ip> <port>")
    sys.exit(1)

host = sys.argv[1]
port = int(sys.argv[2])

name = input("Enter your name: ")

# Generate a random 128-bit AES key
key = os.urandom(16)

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    client_socket.connect((host, port))
    print("Connected to the server.")

    with client_socket.makefile("rb") as reader:

        # Send client name and key in plaintext
        client_socket.sendall(
            (name + "\n" + key.hex() + "\n").encode()
        )

        print(f"AES key: {key.hex()}")

        while True:
            # Encrypt and send message
            message = input(f"\n{name}: ")
            encrypted_message = encrypt(message, key)

            client_socket.sendall(
                (encrypted_message + "\n").encode()
            )

            print(f"Sent ciphertext: {encrypted_message}")
            print(f"Sent plaintext: {message}")

            if message == "[stop chat]":
                break

            # Receive and decrypt server reply
            data = reader.readline()

            if not data:
                print("Server disconnected.")
                break

            encrypted_reply = data.decode().strip()
            reply = decrypt(encrypted_reply, key)

            print(f"\nReceived ciphertext: {encrypted_reply}")
            print(f"Server: {reply}")

            if reply == "[stop chat]":
                break

except (OSError, ValueError) as error:
    print(f"Connection error: {error}")

except KeyboardInterrupt:
    print("\nChat stopped.")

finally:
    client_socket.close()
    print("Connection closed.")