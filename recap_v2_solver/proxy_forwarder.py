"""Local proxy that adds credentials when talking to an authenticated upstream.

Chrome cannot carry proxy credentials on the command line and current stable
will not load unpacked extensions, so an authenticated upstream is fronted by
this loopback listener instead: Chrome connects to 127.0.0.1 with no auth, and
the forwarder injects Proxy-Authorization upstream.
"""

import base64
import socket
import threading
from urllib.parse import unquote, urlparse


class ProxyForwarder:
    def __init__(self, upstream_url):
        p = urlparse(upstream_url)
        if not p.hostname:
            raise ValueError(f'bad proxy url: {upstream_url}')
        self.upstream_host = p.hostname
        self.upstream_port = p.port or (443 if p.scheme == 'https' else 80)

        self.auth_header = b''
        if p.username:
            raw = f'{unquote(p.username)}:{unquote(p.password or "")}'
            token = base64.b64encode(raw.encode()).decode()
            self.auth_header = f'Proxy-Authorization: Basic {token}\r\n'.encode()

        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(('127.0.0.1', 0))
        self._listener.listen(50)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}'

    def stop(self):
        self._stop.set()
        try:
            self._listener.close()
        except Exception:
            pass

    def _accept(self):
        while not self._stop.is_set():
            try:
                client, _ = self._listener.accept()
            except OSError:
                break
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    @staticmethod
    def _pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    def _serve(self, client):
        upstream = None
        try:
            client.settimeout(60)
            buf = b''
            while b'\r\n\r\n' not in buf:
                chunk = client.recv(8192)
                if not chunk:
                    return
                buf += chunk
            header, rest = buf.split(b'\r\n\r\n', 1)

            lines = header.split(b'\r\n')
            # Drop any credentials the client sent; ours are authoritative.
            kept = [l for l in lines[1:]
                    if not l.lower().startswith(b'proxy-authorization')]
            if self.auth_header:
                kept.append(self.auth_header.rstrip(b'\r\n'))
            rebuilt = b'\r\n'.join([lines[0]] + kept) + b'\r\n\r\n'

            upstream = socket.create_connection(
                (self.upstream_host, self.upstream_port), timeout=20)
            upstream.sendall(rebuilt + rest)

            threading.Thread(
                target=self._pump, args=(upstream, client), daemon=True).start()
            self._pump(client, upstream)
        except Exception:
            pass
        finally:
            for sock in (client, upstream):
                try:
                    if sock:
                        sock.close()
                except Exception:
                    pass
