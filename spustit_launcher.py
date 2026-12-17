"""Lokální spouštěč HTML her, Python 3.9+."""
from pathlib import Path
from functools import partial
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import webbrowser
import threading

ROOT = Path(__file__).resolve().parent
HOST = '127.0.0.1'
PORT = 8780


def main():
    if not (ROOT / 'index.html').is_file():
        print('Chyba: vedle skriptu chybí index.html.')
        input('Stiskni Enter pro ukončení.')
        return
    handler = partial(SimpleHTTPRequestHandler, directory=str(ROOT))
    try:
        server = ThreadingHTTPServer((HOST, PORT), handler)
    except OSError as exc:
        print(f'Server nelze spustit na portu {PORT}: {exc}')
        print('Zkontroluj, zda již neběží jiná instance launcheru.')
        input('Stiskni Enter pro ukončení.')
        return
    url = f'http://{HOST}:{PORT}/index.html'
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            print('Herní launcher – lokální server')
            print(f'Adresa: {url}')
            print('Server je dostupný pouze z tohoto počítače.')
            try:
                if not webbrowser.open(url):
                    print('Otevři uvedenou adresu ručně v prohlížeči.')
            except Exception:
                print('Otevři uvedenou adresu ručně v prohlížeči.')
            input('Server běží. Stiskni Enter pro jeho ukončení.\n')
        except (KeyboardInterrupt, EOFError):
            pass
        finally:
            server.shutdown()
            worker.join()
    print('Server byl ukončen.')


if __name__ == '__main__':
    main()
