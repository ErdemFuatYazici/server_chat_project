import socket
import threading
from crypto_utils import *

class Client:
    myPrivateKey = load_private_key('A')
    myCert = load_certificate('A')
    clientsRandomNumbers = []
    randomNumberA = os.urandom(32)
    sharedKey = None

    def __init__(self, host, port):
        self.socket = socket.socket()
        self.socket.connect((host, port))
        self.name = 'A'


        self.send_auth_server()
        self.authenticate()

        self.sendRandomNumber()
        self.receiveResponse('B')
        self.receiveResponse('C')
        self.sendResponse()
        self.sharedKey = generate_shared_key(self.randomNumberA, self.clientsRandomNumbers[0], self.clientsRandomNumbers[1])


        recv_thread = threading.Thread(target=self.receive_messages, args=(self.socket,))
        send_thread = threading.Thread(target=self.send_messages, args=(self.socket,))
        recv_thread.start()
        send_thread.start()

    def receive_messages(self, client_socket):
        print("Chat thread started (receive_messages)")
        while True:

                # 1. Receive raw bytes (could be text or binary)
            data = client_socket.recv(1024)
            if not data:
                break  # Connection closed

            try:

                decoded_text = decrypt_message(self.sharedKey,data)

                print("Received message:", decoded_text)  # Clean text output
            except UnicodeDecodeError:
                # 3. If decoding fails, treat as binary (e.g., encrypted data)
                print("Received binary data (hex):", data.hex())  # Show raw bytes as hex



    def send_messages(self, client_socket):
        while True:
            client_input = input("Enter message: ")
            if client_input == "EXIT":
                break
            try:

                client_input = encrypt_message(self.sharedKey, client_input)
                client_socket.send(client_input)  # Explicit UTF-8 encode

            except Exception as e:
                print("Error sending data:", e)
                break

    def escape(self,data):
        if isinstance(data, str):  # If it's a string, convert it to bytes
            data = data.encode()

        return data.replace(b'|', b'\\x7C')  # Replace | with \x7C

    def unescape(self,data):
        return data.replace(b'\\x7C', b'|')

    def parse_message_delimiter(self, received_data):
        parts = received_data.split(b'|')

        if len(parts) != 3:
            raise ValueError("Invalid message format")

        return {
            'signature': self.unescape(parts[0]),
            'message': self.unescape(parts[1]),
            'certificate': self.unescape(parts[2]),
        }


    def authenticate(self):

        server_message = self.socket.recv(2048)

        encrypted_data = decrypt_large_data(self.myPrivateKey, server_message)
        pure_data = self.parse_message_delimiter(encrypted_data)

        sendCert = x509.load_pem_x509_certificate(
            pure_data['certificate'],
            default_backend()
        )
        loadCert = load_certificate('S')
        if loadCert == sendCert:
            print("Authentication successful")
        else:
            os._exit(1)

        verify_message(load_public_key('S'), pure_data['message'], pure_data['signature'])

    def send_auth_server(self):
        cert = load_certificate(self.name)
        cert = cert.public_bytes(encoding=serialization.Encoding.PEM)

        serverPubKey = load_public_key("S")

        authMessage = "A"

        sign = sign_message(self.myPrivateKey, authMessage)


        message_to_send = b'|'.join([
            self.escape(sign),
            self.escape(authMessage.encode()),
            self.escape(cert)
        ])

        encrypted_message = encrypt_large_data(serverPubKey, message_to_send)

        self.socket.send(encrypted_message)

    def sendRandomNumber(self):

        sign = sign_message(self.myPrivateKey, self.randomNumberA)

        message_to_send = b'|||'.join([
            sign,
            self.randomNumberA,
        ])

        bPublicKey = load_public_key("B")
        cPublicKey = load_public_key("C")

        encryptedMessageForB = encrypt_large_data(bPublicKey, message_to_send)
        encryptedMessageForC = encrypt_large_data(cPublicKey, message_to_send)

        self.socket.send(encryptedMessageForB)
        print("*****************************************")
        print(message_to_send)
        print("*****************************************")
        self.socket.send(encryptedMessageForC)

    def sendResponse(self):

        sign = sign_message(self.myPrivateKey, self.clientsRandomNumbers[0])

        message_to_sendB = b'|||'.join([
            sign,
            self.clientsRandomNumbers[0],
        ])
        sign = sign_message(self.myPrivateKey, self.clientsRandomNumbers[1])

        message_to_sendC = b'|||'.join([
            sign,
            self.clientsRandomNumbers[1],
        ])

        bPublicKey = load_public_key("B")
        cPublicKey = load_public_key("C")

        encryptedMessageForB = encrypt_large_data(bPublicKey, message_to_sendB)
        encryptedMessageForC = encrypt_large_data(cPublicKey, message_to_sendC)

        self.socket.send(encryptedMessageForB)
        self.socket.send(encryptedMessageForC)

    def receive_random(self, client):

        server_message = self.socket.recv(4096)

        encrypted_data = decrypt_large_data(self.myPrivateKey, server_message)
        unpadder = sym_padding.PKCS7(128).unpadder()
        data = unpadder.update(encrypted_data) + unpadder.finalize()
        pure_data = data.split(b'|||')


        verify_message(load_public_key(client), pure_data['message'], pure_data['signature'])
        numbers = pure_data['message'].decode().split('|')


        self.clientsRandomNumbers.append(numbers[0])


    def receiveResponse(self, client):
        server_message = self.socket.recv(4096)

        encrypted_data = decrypt_large_data(self.myPrivateKey, server_message)
        pure_data = encrypted_data.split(b'|||')

        verify_message(load_public_key(client), pure_data[1], pure_data[0])

        self.clientsRandomNumbers.append(pure_data[1])


        if self.randomNumberA != pure_data[2].rstrip(b'\r'):
            print("RANDOM NUMBER A DOESNT MATCH")

if __name__ == '__main__':
    Client('127.0.0.1', 7632)