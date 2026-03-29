## Secure Chat System

This project implements a multi-client secure chat prototype with:
- 1 server
- 3 clients (A, B, C)
- certificate-based authentication
- RSA signatures
- hybrid RSA + AES encryption
- shared session key derivation from client random contributions

## Run

Start the server first:

python server.py

Then start clients in order:

python client_A.py
python client_B.py
python client_C.py

## Protocol Design

This project is based on a custom-designed secure key establishment protocol 
between three clients (A, B, C), using:

- RSA-based authentication (PKI)
- Challenge-response mechanism with nonces
- Shared session key derivation: Kabc = H(NA || NB || NC)
- Hybrid encryption (RSA + AES)

See full protocol design:
protocol-design.pdf
