# ITCS411 — Secure Client-Server Communication Using TLS

## Requirements
Python 3 (built-in socket and ssl modules), and OpenSSL for certificate generation. No pip packages are required. The project uses a turn-based chat and serves one client at a time, accepting the next after disconnection.

## Generate the certificate on the server
The included `server.crt` is the public certificate used for the screenshots. The submission ZIP excludes `server.key`. If you are running from the ZIP, generate a new certificate and matching private key in the extracted folder. If you already have the matching local `server.key`, use the existing pair.

```powershell
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -keyout server.key -out server.crt -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

If `openssl` is unavailable in PowerShell, use WSL or invoke the Git for Windows executable directly by replacing `openssl` with `& "C:/Program Files/Git/usr/bin/openssl.exe"`. The command issues a certificate valid for 365 days with SAN entries for `localhost` and `127.0.0.1`. For another server IP, include that IP in the SAN. Keep `server.key` on the server and share only the freshly generated `server.crt` with the client.

## Configure trust
Copy only server.crt to the client folder through a trusted channel before connecting. For the local exercise both programs can use the same folder. The client loads this certificate as its trust anchor and uses CERT_REQUIRED, check_hostname=True and server_hostname=host. OpenSSL checks certificate trust, validity dates and the hostname or IP during the handshake. Invalid certificates cause the connection to be rejected before chat starts. Never disable verification.

## Run
Terminal 1: `python server.py`

Terminal 2: `python client.py 127.0.0.1 9999`

The client sends a message, the server replies, and this repeats. Type `[stop chat]` on either side to end the session. Both peers call unwrap() to exchange TLS close notifications and close the TCP connection. Ctrl+C stops the server.

## Test untrusted certificate (PowerShell)
Keep the original server running and its certificate unchanged. In another terminal, run these commands from the project folder to create a separate client with a different trust anchor:

```powershell
New-Item -ItemType Directory -Force untrusted
Copy-Item client.py untrusted/client.py
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -keyout untrusted/wrong.key -out untrusted/server.crt -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
python untrusted/client.py 127.0.0.1 9999
```

Expected output includes `Certificate verification failed. Connection rejected.` and `Reason: self-signed certificate`. This client trusts a different certificate with the same SAN. Keep the `untrusted` folder out of the submission.

## How TLS works
The server presents its self-signed X.509 certificate during the TLS handshake and proves possession of the corresponding private key. The client verifies its preconfigured trust, validity and identity. TLS negotiates shared session secrets and derives traffic keys, which are not transmitted in plaintext. The SSL sockets encrypt and authenticate messages automatically. Unlike Assignment 1, the programs do not manually encrypt each message using AES-CBC or exchange an application AES key. The minimum permitted TLS version is 1.2; the test negotiated TLS 1.3 with TLS_AES_256_GCM_SHA384.

## Evidence and submission
The screenshots present console output and inputs from separate Python processes run locally on Windows on 11 December 2026.

- [Successful TLS chat](screenshots/image.png) shows certificate verification, a message and reply, and graceful TLS shutdown.
- [Untrusted certificate rejected](screenshots/unstrusted.png) shows the client rejecting the server before the chat starts.
