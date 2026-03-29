import socket
import threading
import datetime
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization,hashes
from crypto_utils import decrypt_large_data, load_private_key, load_public_key, verify_message, load_certificate, \
    sign_message, encrypt_large_data, verify_self_signed_cert

def generate_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key =  private_key.public_key()
    return private_key, public_key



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


def create_self_signed_cert(private_key, entity_name):
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IR"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Limerick"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Castlestroy"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Chat System"),
        x509.NameAttribute(NameOID.COMMON_NAME, entity_name),
    ])

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .sign(private_key, hashes.SHA256())
    )

    cert_filename = f"{entity_name}_certificate.pem"
    with open(cert_filename, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))
    print(f"Generate self_signed certificate for {entity_name}")


class Server:
    for entity in ["A", "B", "C", "S"]:
        print(f"\n Generating keys for {entity}...")
        # generate rsa key pair
        private_key, public_key = generate_key_pair()

        # save private and public keys
        save_private_key(private_key, f"{entity}_private.pem")
        save_public_key(public_key, f"{entity}_public.pem")

        print(f"Private key saved:{entity}_private.pem")
        print(f"public key saved:{entity}_public.pem")

        create_self_signed_cert(private_key, entity)
        print(f"certificate saved: {entity}_certificate.pem")
    print("\n key and certificate generation completed successfully")

    Clients =[]
    thread_list =[]
    Certificates = [ load_certificate('S'), load_certificate('A'), load_certificate('B'), load_certificate('C')]
    PublicKeys = [load_public_key('A'),load_public_key('B'),load_public_key('C')]
    sPrivKey = load_private_key('S')

    def __init__(self, host, port):

        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.bind((host, port))
        self.socket.listen()
        self.name = 'S'
        print(f"Listening on {host}:{port}")

        # Auth phase (first 3 clients)
        self.authenticate()
        self.sendAuthentication()
        self.keyExchange()

        # Chat phase (reuse existing clients)
        for client in self.Clients:
            thread = threading.Thread(
                target=self.handle_client_chat,
                args=(client['socket'],)  # Use the existing socket
            )
            thread.start()
            self.thread_list.append(thread)

    def unescape(self,data):
        return data.replace(b'\\x7C', b'|')
    def escape(self,data):
        return data.replace(b'|', b'\\x7C')  # Replace | with \x7C

    def handle_client_chat(self,client_socket):
        print("-------------------------------------------------------------------")
        while True:
            data = client_socket.recv(1024)
            for client in self.Clients:
                client['socket'].send(data)

            if data == "EXIT":
                break
        client_socket.close()
        self.Clients.remove(client_socket)

    def parse_message_delimiter(self,received_data):
        parts = received_data.split(b'|')

        if len(parts) != 3:
            raise ValueError("Invalid message format")

        return {
            'signature': self.unescape(parts[0]),
            'message': self.unescape(parts[1]),
            'certificate': self.unescape(parts[2]),
        }

    def authenticate(self):
        sPrivKey = load_private_key('S')

        while len(self.Clients) != 3:
            client_socket, address = self.socket.accept()
            print("Accepted connection from %s:%d"%(address[0], address[1]))

            msg = client_socket.recv(2048)

            encrypted_data = decrypt_large_data(sPrivKey, msg)
            pure_data = self.parse_message_delimiter(encrypted_data)

            cert = x509.load_pem_x509_certificate(
                pure_data['certificate'],
                default_backend()
            )
            currentClient = verify_self_signed_cert( cert, self.Certificates, self.Clients,client_socket)

            verify_message(load_public_key(currentClient), pure_data['message'], pure_data['signature'])


        print("All Clients Are Present")
    def sendAuthentication(self):
        cert = self.Certificates[0]
        cert = cert.public_bytes(encoding=serialization.Encoding.PEM)

        authMessage = "S"

        sign = sign_message(self.sPrivKey, authMessage)

        message_to_send = b'|'.join([
            self.escape(sign),
            self.escape(authMessage.encode()),
            self.escape(cert)
        ])

        for item in self.Clients:
            encrypted_message = encrypt_large_data(item['publicKey'], message_to_send)
            item['socket'].send(encrypted_message)

    def keyExchange(self):
        self.Clients.sort(key=lambda x: x['name'])
        msg = self.Clients[0]['socket'].recv(2048)
        print("What server see when the key exchange is taking place: ")
        print (msg)

        self.Clients[1]['socket'].send(msg)

        msg = self.Clients[0]['socket'].recv(2048)
        print("What server see when the key exchange is taking place: ")
        print(msg)
        self.Clients[2]['socket'].send(msg)

        msg = self.Clients[1]['socket'].recv(2048)
        self.Clients[0]['socket'].send(msg)

        msg = self.Clients[1]['socket'].recv(2048)
        self.Clients[2]['socket'].send(msg)

        msg = self.Clients[2]['socket'].recv(2048)
        self.Clients[0]['socket'].send(msg)

        msg = self.Clients[2]['socket'].recv(2048)
        self.Clients[1]['socket'].send(msg)

        # Completes Challenge~Response
        msg = self.Clients[0]['socket'].recv(2048)
        self.Clients[1]['socket'].send(msg)

        msg = self.Clients[0]['socket'].recv(2048)
        self.Clients[2]['socket'].send(msg)









if __name__ == '__main__':
    server = Server('127.0.0.1', 7632)
