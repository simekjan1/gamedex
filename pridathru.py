"""Offline přidávání her do stávajícího HTML launcheru."""
import json
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LAUNCHER = ROOT / 'index.html'
DATA = ROOT / 'data'
STRING = r'"(?:[^"\\\r\n]|\\.)*"'
ITEM = re.compile(r'\s*\{\s*name:\s*(?P<name>'+STRING+r')\s*,\s*genre:\s*(?P<genre>'+STRING+r')\s*,\s*path:\s*(?P<path>'+STRING+r')\s*(?:,\s*unfinished:\s*(?:true|false)\s*)?,?\s*\}\s*(?P<comma>,?)\s*')
BLOCK = re.compile(r'(?m)^([ \t]*)const games = \[\s*\n(.*?)^([ \t]*)\];[ \t]*\r?$', re.S | re.M)


def inspect_list(source):
    matches = list(BLOCK.finditer(source))
    if len(matches) != 1:
        raise ValueError('Nelze jednoznačně najít seznam const games. Soubor nebyl změněn.')
    block = matches[0]
    items = []
    offset = block.start(2)
    for line in block.group(2).splitlines(keepends=True):
        if line.strip():
            match = ITEM.fullmatch(line)
            if not match:
                raise ValueError(f'Neznámý formát položky na řádku {source.count(chr(10), 0, offset)+1}.')
            for key in ('name', 'genre', 'path'):
                json.loads(match[key])
            items.append((offset, line, match))
        offset += len(line)
    if any(not m['comma'] for _, _, m in items[:-1]):
        raise ValueError('V existujícím seznamu chybí oddělovací čárka. Soubor nebyl změněn.')
    return block, items


def add_game(source, name, genre, relative, unfinished=False):
    block, items = inspect_list(source)
    for _, _, match in items:
        if os.path.normcase(json.loads(match['path'])) == os.path.normcase(relative):
            raise ValueError('Tento spouštěcí soubor již v launcheru je.')
    if items and not items[-1][2]['comma']:
        offset, line, match = items[-1]
        pos = offset + line.rfind('}') + 1
        source = source[:pos] + ',' + source[pos:]
        block, items = inspect_list(source)
    def quote(value):
        return json.dumps(value, ensure_ascii=False).replace('<', r'\u003c').replace('\u2028', r'\u2028').replace('\u2029', r'\u2029')
    newline = '\r\n' if '\r\n' in source else '\n'
    entry = block[1] + '  { name: ' + quote(name) + ', genre: ' + quote(genre) + ', path: ' + quote(relative)
    if unfinished:
        entry += ', unfinished: true'
    entry += ' },' + newline
    pos = block.end(2)
    result = source[:pos] + entry + source[pos:]
    inspect_list(result)
    return result, source.count('\n', 0, pos) + 1, len(items) + 1


def choose_file():
    if os.name != 'nt':
        return input('Cesta k HTML souboru (Enter = zrušit): ').strip().strip('"')
    import ctypes as c
    from ctypes import wintypes as w

    class OPENFILENAMEW(c.Structure):
        _fields_ = [
            ('lStructSize', w.DWORD), ('hwndOwner', w.HWND),
            ('hInstance', w.HINSTANCE), ('lpstrFilter', w.LPCWSTR),
            ('lpstrCustomFilter', w.LPWSTR), ('nMaxCustFilter', w.DWORD),
            ('nFilterIndex', w.DWORD), ('lpstrFile', w.LPWSTR),
            ('nMaxFile', w.DWORD), ('lpstrFileTitle', w.LPWSTR),
            ('nMaxFileTitle', w.DWORD), ('lpstrInitialDir', w.LPCWSTR),
            ('lpstrTitle', w.LPCWSTR), ('Flags', w.DWORD),
            ('nFileOffset', w.WORD), ('nFileExtension', w.WORD),
            ('lpstrDefExt', w.LPCWSTR), ('lCustData', c.c_ssize_t),
            ('lpfnHook', c.c_void_p), ('lpTemplateName', w.LPCWSTR),
            ('pvReserved', c.c_void_p), ('dwReserved', w.DWORD),
            ('FlagsEx', w.DWORD)]

    user = c.WinDLL('user32', use_last_error=True)
    dialog = c.WinDLL('comdlg32', use_last_error=True)
    user.GetForegroundWindow.restype = w.HWND
    user.SetForegroundWindow.argtypes = [w.HWND]
    user.SetForegroundWindow.restype = w.BOOL
    dialog.GetOpenFileNameW.argtypes = [c.POINTER(OPENFILENAMEW)]
    dialog.GetOpenFileNameW.restype = w.BOOL
    dialog.CommDlgExtendedError.restype = w.DWORD
    owner = user.GetForegroundWindow()
    buf = c.create_unicode_buffer(32768)
    filters = c.create_unicode_buffer('HTML hry\0*.html;*.htm\0\0')
    ofn = OPENFILENAMEW()
    ofn.lStructSize = c.sizeof(ofn)
    ofn.hwndOwner = owner
    ofn.lpstrFilter = c.cast(filters, w.LPCWSTR)
    ofn.nFilterIndex = 1
    ofn.lpstrFile = c.cast(buf, w.LPWSTR)
    ofn.nMaxFile = len(buf)
    ofn.lpstrInitialDir = str(DATA)
    ofn.lpstrTitle = 'Vyber spouštěcí soubor hry'
    ofn.Flags = 0x80000 | 0x1000 | 0x800 | 0x8
    try:
        if dialog.GetOpenFileNameW(c.byref(ofn)):
            return buf.value
        error = dialog.CommDlgExtendedError()
        if error:
            raise OSError(f'Chyba dialogu Windows: {error:#x}')
        return ''
    finally:
        if owner:
            user.SetForegroundWindow(owner)


def required(prompt):
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print('Tento údaj je povinný.')


def yes(prompt):
    while True:
        answer = input(prompt).strip().lower()
        if answer in ('a', 'ano'):
            return True
        if answer in ('', 'n', 'ne'):
            return False
        print('Zadej A pro ano nebo N pro ne.')


def add_one():
    print('\nPŘIDÁNÍ HRY DO LAUNCHERU – verze 1.1\n', flush=True)
    if not DATA.is_dir():
        raise ValueError('Vedle skriptu chybí složka data.')
    original = LAUNCHER.read_bytes()
    encoding = 'utf-8-sig' if original.startswith(b'\xef\xbb\xbf') else 'utf-8'
    source = original.decode(encoding)
    inspect_list(source)
    selected = choose_file()
    if not selected:
        print('Výběr byl zrušen. Nic se nezměnilo.')
        return
    file = Path(selected).resolve()
    if not file.is_file() or file.suffix.lower() not in ('.html', '.htm'):
        raise ValueError('Vyber existující HTML soubor.')
    if not file.is_relative_to(DATA.resolve()) or not file.is_relative_to(ROOT):
        raise ValueError('Hra musí být uvnitř složky data.')
    relative = file.relative_to(ROOT).as_posix()
    print('Vybraný soubor:', relative)
    name = required('Název hry: ')
    genre = required('Kategorie nebo žánr: ')
    unfinished = yes('Je hra rozpracovaná? [a/N]: ')
    result, line, count = add_game(source, name, genre, relative, unfinished)
    print(f'\nNázev: {name}\nKategorie: {genre}\nCesta: {relative}\nRozpracováno: {"ano" if unfinished else "ne"}')
    if not yes('Přidat hru? [a/N]: '):
        print('Zrušeno. Nic se nezměnilo.')
        return
    if LAUNCHER.read_bytes() != original:
        raise ValueError('Launcher byl mezitím změněn. Spusť skript znovu.')
    backup_dir = ROOT / 'zalohy_launcheru'
    backup_dir.mkdir(exist_ok=True)
    backup = backup_dir / ('index-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.html')
    with backup.open('xb') as f:
        f.write(original)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as f:
            temp = Path(f.name)
            f.write(result.encode(encoding))
        if LAUNCHER.read_bytes() != original:
            raise ValueError('Launcher byl mezitím změněn. Spusť skript znovu.')
        os.replace(temp, LAUNCHER)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()
    print(f'\nHra byla přidána na řádek {line}.\nCelkový počet her: {count}\nZáloha: {backup}\nV prohlížeči stiskni Ctrl+F5.')


def main():
    while True:
        try:
            add_one()
        except Exception as error:
            print(f'\nOperace nedokončena: {error}')
        if not yes('\nChceš přidat další hru? [a/N]: '):
            return


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print('\nUkončeno.')
