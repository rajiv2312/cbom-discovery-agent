"""Minimal real SMTP+STARTTLS stand-ins for testing fingerprint_starttls --
same pattern as enterprise_network.py's ssh_stand_in: just enough of the
protocol for a real client (openssl s_client -starttls smtp) to complete a
genuine TLS handshake against a genuine socket, nothing about the TLS itself
is faked. One variant offers STARTTLS; one deliberately doesn't, to exercise
the "plaintext only, no opportunistic TLS" detection path.
"""
import socket
import ssl
import threading


def _serve_one(listener, handle_conn):
    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()


def starttls_smtp_stand_in(certfile, keyfile):
    """Offers STARTTLS and completes a real TLS handshake on it."""
    listener = socket.create_server(("127.0.0.1", 0))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)

    def handle(conn):
        try:
            conn.settimeout(5)
            conn.sendall(b"220 mail.corp.internal ESMTP stand-in\r\n")
            conn.recv(1024)  # EHLO
            conn.sendall(b"250-mail.corp.internal\r\n250 STARTTLS\r\n")
            conn.recv(1024)  # STARTTLS
            conn.sendall(b"220 go ahead\r\n")
            tls_conn = ctx.wrap_socket(conn, server_side=True)
            tls_conn.recv(1024)
            tls_conn.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    _serve_one(listener, handle)
    return listener, listener.getsockname()[1]


def plaintext_smtp_stand_in():
    """Never offers STARTTLS, and refuses it if asked anyway -- an
    opportunistic-TLS-unaware legacy service, exactly the case that a
    direct-TLS-only probe would misreport as nothing found."""
    listener = socket.create_server(("127.0.0.1", 0))

    def handle(conn):
        try:
            conn.settimeout(5)
            conn.sendall(b"220 legacy-mail.corp.internal ESMTP stand-in\r\n")
            conn.recv(1024)  # EHLO
            conn.sendall(b"250 legacy-mail.corp.internal\r\n")  # no STARTTLS advertised
            data = conn.recv(1024)
            if data.strip().upper().startswith(b"STARTTLS"):
                conn.sendall(b"502 command not implemented\r\n")
        except OSError:
            pass
        finally:
            conn.close()

    _serve_one(listener, handle)
    return listener, listener.getsockname()[1]
