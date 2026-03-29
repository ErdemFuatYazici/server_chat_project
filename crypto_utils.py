import hashlib
import os

from cryptography.hazmat.primitives import padding as sym_padding  # Correct import for symmetric padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization, hashes
import datetime
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


def encrypt_message(key, message):
    """Encrypt with AES-CBC using your shared key."""
    iv = os.urandom(16)  # Always generate a new IV
    padder = sym_padding.PKCS7(128).padder()

    if isinstance(message, str):
        message = message.encode('utf-8')
    padded_data = padder.update(message) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return iv + ciphertext

def encrypt_large_data(public_key, data):
    """Encrypt large data with hybrid AES+RSA."""
    try:
        # Generate random AES key and IV
        aes_key = os.urandom(32)  # AES-256
        iv = os.urandom(16)  # CBC IV

        # Pad and encrypt data with AES
        padder = sym_padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()



        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        encrypted_data = encryptor.update(padded_data) + encryptor.finalize()

        # Encrypt the AES key with RSA-OAEP
        encrypted_key = public_key.encrypt(
            aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )


        return iv + encrypted_key + encrypted_data  # Combined: IV(16) + EncKey(256) + EncData(N)

    except Exception as e:
        print(f"Encryption failed: {e}")
        raise  # Re-raise the exception instead of returning None


def decrypt_message(key: bytes, encrypted_data: bytes) -> bytes:
    """Safely decrypt AES-CBC encrypted data with padding validation"""
    try:
        # Split IV and ciphertext (first 16 bytes are IV)
        if len(encrypted_data) < 16:
            raise ValueError("Data too short to contain IV")

        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]

        # Setup cipher
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()

        # Decrypt and handle padding
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        # Validate and remove padding
        unpadder = sym_padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_plaintext)
        plaintext += unpadder.finalize()  # This verifies padding

        return plaintext.decode('utf-8')

    except ValueError as e:
        # Specific error for padding issues
        print(f"Padding error - possible corrupt/tampered data: {e}")
        return "[DECRYPTION FAILED - INVALID PADDING]"
    except Exception as e:
        # General decryption errors
        print(f"Decryption error: {e}")
        return "[DECRYPTION FAILED]"

def decrypt_large_data(private_key, encrypted_data):
    """Decrypt large data encrypted with hybrid AES+RSA."""
    try:
        # Extract components from the encrypted data
        iv = encrypted_data[:16]  # First 16 bytes are IV
        encrypted_key = encrypted_data[16:16+256]  # Next 256 bytes are encrypted AES key
        ciphertext = encrypted_data[16+256:]  # Rest is the encrypted data

        # Decrypt the AES key with RSA-OAEP
        aes_key = private_key.decrypt(
            encrypted_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Decrypt the data with AES-CBC
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()

        # Unpad the data
        unpadder = sym_padding.PKCS7(128).unpadder()
        data = unpadder.update(padded_data) + unpadder.finalize()

        return data

    except Exception as e:
        raise ValueError("Decryption failed") from e


def generate_shared_key(client1_random, client2_random, client3_random):

    # Combine all contributions (in real implementation this would happen over network)
    combined = client1_random + client2_random + client3_random

    # Hash the combination to get a fixed-length 256-bit key
    sha256 = hashlib.sha256()
    sha256.update(combined)
    shared_key = sha256.digest()  # 32 bytes (256 bits)

    # Format as an RSA key (this creates a symmetric key, not RSA key pair)
    return shared_key

def sign_message(private_key, message):
    """Sign a message (returns signature)."""
    hashed_msg = hashes.Hash(hashes.SHA256())
    if isinstance(message, str):
        message = message.encode()

    hashed_msg.update(message)
    digest = hashed_msg.finalize()

    signature = private_key.sign(
        digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def verify_message(client_public_key, receivedMessage, signature):
    """Verify the signature against the received hash."""
    hashed_msg = hashes.Hash(hashes.SHA256())
    hashed_msg.update(receivedMessage)
    digest = hashed_msg.finalize()
    try:
        client_public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("✅ Signature is valid! Message is authentic.")
        return True
    except InvalidSignature:
        print("❌ Signature is invalid! Possible tampering.")
        return False



def save_private_key(private_key, filename):
        """"save public key """
        with open(filename, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))


def save_public_key(public_key, filename):

    with open(filename, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo

        ))


def load_private_key(filename):
    with open(filename + "_private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )
    return private_key

def load_public_key(filename):
    with open(filename + "_public.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )
    return public_key

def load_certificate(filename):
    with open(filename + "_certificate.pem", "rb") as f:
        cert = x509.load_pem_x509_certificate(
            f.read(),
            default_backend()
        )
    return cert


def verify_self_signed_cert(sendCert, loadCert, clientArray, clientSocket):

    for cert in loadCert:
        if cert == sendCert:
            clientName = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value if cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME) else None,
            clientName = str(clientName)[2]

            client ={'name' : clientName,
                     'socket': clientSocket,
                     'certificate': load_certificate(str(clientName)),
                     'publicKey': load_public_key(str(clientName)),}

            clientArray.append(client)
            return clientName




    return  'False'


def create_timestamp():
    current_datetime = datetime.now(datetime.timezone.utc)
    timestamp = int(current_datetime.timestamp())
    return timestamp

