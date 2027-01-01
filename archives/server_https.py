"""Transcription de la première version affichée sur Ubuntu-Server."""
import ssl
from http.server import HTTPServer, SimpleHTTPRequestHandler
from functools import partial
handler = partial(SimpleHTTPRequestHandler, directory="www")
server = HTTPServer(("192.168.47.136", 4443), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(certfile="server.crt", keyfile="server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
print("Serveur HTTPS démarré")
print("https://site.test:4443")
server.serve_forever()
