#!/usr/bin/env python3
"""HTML Game Inspector 2.0 — Python 3.9+, pouze statické čtení."""
import argparse, csv, hashlib, os, re, sys, time
from collections import Counter, defaultdict
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote, urljoin

HTML={'.html','.htm','.xhtml'}
CODE={'.js','.mjs','.css'}
RISK={'.exe','.com','.bat','.cmd','.ps1','.vbs','.vbe','.wsf','.hta','.msi','.scr','.dll','.jar','.sh','.py'}
REMOTE=re.compile(r'^(?:https?:)?//|^wss?://',re.I)
CALL=re.compile(r'''\b(?:fetch|importScripts|sendBeacon|WebSocket|EventSource)\s*\(\s*['"`]((?:https?:)?//[^'"`\s]+|wss?://[^'"`\s]+)|\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*['"]((?:https?:)?//[^'"\s]+)''',re.I)
REDIRECT=re.compile(r'''\b(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()\s*['"]((?:https?:)?//[^'"\s]+)''',re.I)
CSS=re.compile(r'''url\(\s*['"]?([^'"\s)]+)|@import\s+['"]([^'"]+)''',re.I)
IMPORT=re.compile(r'''\b(?:import\s+(?:[^;\n]{0,200}?\s+from\s+)?|import\s*\(\s*|export\s+[^;\n]{0,200}?\s+from\s+)['"]([^'"]+)''')
SIGNALS={
 'klávesnice':r'\b(?:keydown|keyup|keypress|onkeydown|onkeyup)\b',
 'syntéza řeči':r'\b(?:speechSynthesis|SpeechSynthesisUtterance)\b',
 'zvuk':r'\b(?:AudioContext|webkitAudioContext|Howler|Howl|HTMLAudioElement)\b|\bnew\s+Audio\s*\(',
 'Canvas':r'\b(?:HTMLCanvasElement|getContext\s*\(\s*[\'\"]2d)\b',
 'WebGL':r'\b(?:WebGLRenderingContext|WebGL2RenderingContext|webgl2?)\b',
 'WebAssembly':r'\bWebAssembly\b',
 'obecné síťové API':r'\b(?:XMLHttpRequest|fetch\s*\(|WebSocket|EventSource|sendBeacon)\b',
 'Phaser':r'\bPhaser\.(?:Game|Scene|AUTO)\b', 'Unity':r'\b(?:createUnityInstance|UnityLoader)\b',
 'Godot':r'\b(?:GodotRuntime|GodotConfig)\b', 'Ruffle':r'\b(?:RufflePlayer|ruffle-player)\b',
 'Construct':r'\b(?:C3_Runtime|cr_createRuntime)\b', 'Three.js':r'\bTHREE\.(?:Scene|WebGLRenderer)\b',
 'PixiJS':r'\bPIXI\.(?:Application|Renderer)\b', 'Emscripten':r'\b(?:emscripten|HEAPU8)\b'}
SIGNALS={k:re.compile(v,re.I) for k,v in SIGNALS.items()}
ANALYTICS=('google-analytics.com','googletagmanager.com','doubleclick.net','googlesyndication.com','clarity.ms','hotjar.com','segment.io')

def analytics(u):
    try: h=urlsplit('https:'+u if u.startswith('//') else u).hostname or ''
    except ValueError: return False
    return any(h==x or h.endswith('.'+x) for x in ANALYTICS)

def clean(s): return str(s).replace('\n',' ').replace('\r',' ').replace('`','').replace('\x00','')[:350]

class Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.refs=[]; self.links=set(); self.base=''; self.count=Counter(); self.code=[]; self.mode=None; self.redirects=[]
    def handle_starttag(self,t,attrs):
        a=dict(attrs); self.count[t]+=1
        for k in ('aria-label','aria-labelledby','aria-live','role','tabindex','alt'):
            if k in a: self.count[k]+=1
        if t=='base' and not self.base: self.base=a.get('href') or ''
        if t=='meta' and (a.get('http-equiv') or '').lower()=='refresh':
            m=re.search(r'url\s*=\s*(.+)',a.get('content') or '',re.I)
            if m: self.redirects.append(m[1].strip(' \"\''))
        if t in ('script','iframe','embed','object','img','audio','video','source','track','input'):
            v=a.get('data' if t=='object' else 'src')
            if v: self.refs.append((t,v))
        if t=='link' and a.get('href'):
            rel=(a.get('rel') or '').lower().split()
            if set(rel)&{'stylesheet','icon','shortcut','apple-touch-icon','manifest','preload','modulepreload'}:
                self.refs.append(('ikona' if set(rel)&{'icon','apple-touch-icon'} else 'link',a['href']))
        if t=='a' and a.get('href') and REMOTE.match(a['href']): self.links.add(a['href'][:350])
        if t in ('script','style'): self.mode=t
        if a.get('style'): self.code.append(('style',a['style']))
    def handle_endtag(self,t):
        if t==self.mode: self.mode=None
    def handle_data(self,d):
        if self.mode: self.code.append((self.mode,d))
    def handle_startendtag(self,t,a): self.handle_starttag(t,a); self.handle_endtag(t)

def inspect(page,root,limit):
    r={'soubor':page.relative_to(root).as_posix(),'velikost_MiB':round(page.stat().st_size/1048576,2),'sha256':'','kategorie':'','externi':'','analytika':'','chybi_podstatne':'','chybi_doplnky':'','nejednoznacne':'','sitove_API':'','pristupnost':'','technologie':'','vlozena_data':0,'webove_odkazy':0,'poznamky':''}
    h=hashlib.sha256()
    with page.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''): h.update(chunk)
    r['sha256']=h.hexdigest()
    if page.stat().st_size>limit: r['kategorie']='NEPROVERENO_LIMIT'; return r
    ext=set(); track=set(); missing=set(); minor=set(); ambiguous=set(); redirects=set(); embeds=set(); signals=set(); visited=set(); counts=Counter(); notes=[]
    def process(path,depth=0):
        if path in visited: return
        if depth>12 or len(visited)>=300 or path.stat().st_size>limit:
            ambiguous.add('Limit závislostí: '+str(path.name)); return
        visited.add(path)
        content=path.read_bytes().decode('utf-8-sig',errors='replace')
        if '\ufffd' in content: notes.append('Možná odlišné kódování')
        p=Parser()
        if path.suffix.lower() in HTML:
            p.feed(content); p.close(); counts.update(p.count); r['webove_odkazy']+=len(p.links)
        else: p.code.append(('style' if path.suffix.lower()=='.css' else 'script',content))
        refs=p.refs
        for kind,code in p.code:
            if kind=='style': refs.extend(('CSS',a or b) for a,b in CSS.findall(code))
            else:
                for name,pat in SIGNALS.items():
                    if name not in signals and pat.search(code): signals.add(name)
                refs.extend(('síťové volání',a or b) for a,b in CALL.findall(code))
                refs.extend(('import',v) for v in IMPORT.findall(code))
                redirects.update(REDIRECT.findall(code))
        redirects.update(v for v in p.redirects if REMOTE.match(v))
        if REMOTE.match(p.base): ambiguous.add('Externí BASE: '+clean(p.base))
        for kind,v in refs:
            v=v.strip()
            if not v or v.startswith('#'): continue
            if v.lower().startswith(('data:','blob:')): r['vlozena_data']+=1; continue
            if REMOTE.match(v):
                label=kind+': '+clean(v)
                if analytics(v): track.add(label)
                else:
                    ext.add(label)
                    if kind in ('iframe','object','embed'): embeds.add(label)
                continue
            if v.lower().startswith(('javascript:','mailto:','tel:','about:')): continue
            try:
                if REMOTE.match(p.base):
                    resolved=urljoin(p.base,v); (track if analytics(resolved) else ext).add(kind+': '+clean(resolved)); continue
                if v.startswith('/') or re.match(r'^[\w+.-]+:',v) or any(x in v for x in ('${','{{','\\')):
                    ambiguous.add(kind+': '+clean(v)); continue
                base=path.parent
                if p.base:
                    b=unquote(urlsplit(p.base).path); base=(base/b) if b.endswith('/') else (base/b).parent
                target=(base/unquote(urlsplit(v).path)).resolve()
                if not target.is_relative_to(root): ambiguous.add('Mimo složku: '+clean(v)); continue
                if not target.is_file(): (minor if kind in ('ikona','img') else missing).add(kind+': '+clean(v)); continue
                if target.suffix.lower() in CODE|HTML: process(target,depth+1)
            except (OSError,ValueError) as e: ambiguous.add(kind+': '+clean(v)+' — '+clean(e))
    process(page)
    if redirects: r['kategorie']='MOZNE_PRESMEROVANI'
    elif embeds: r['kategorie']='EXTERNI_VLOZENY_OBSAH'
    elif missing: r['kategorie']='CHYBI_POTENCIALNE_PODSTATNE'
    elif ext: r['kategorie']='EXTERNI_ZDROJE'
    elif ambiguous: r['kategorie']='NEJEDNOZNACNE_ZAVISLOSTI'
    elif 'obecné síťové API' in signals: r['kategorie']='KANDIDAT_OFFLINE_SITOVE_API'
    else: r['kategorie']='KANDIDAT_OFFLINE'
    access=[f'{k}: {counts[k]}' for k in ('button','input','select','textarea','aria-label','aria-labelledby','aria-live','role','tabindex','alt') if counts[k]]
    access+=sorted(signals&{'klávesnice','syntéza řeči','zvuk'})
    if counts['audio']: access.append('HTML audio')
    if counts['canvas']: signals.add('Canvas')
    r['pristupnost']=' | '.join(access); r['technologie']=' | '.join(sorted(signals-{'klávesnice','syntéza řeči','zvuk','obecné síťové API'}))
    r['sitove_API']='ano' if 'obecné síťové API' in signals else 'ne'
    for key,values in [('externi',ext|{'přesměrování: '+clean(v) for v in redirects}),('analytika',track),('chybi_podstatne',missing),('chybi_doplnky',minor),('nejednoznacne',ambiguous)]:
        r[key]=' | '.join(sorted(values)[:30]) + (f' | … celkem {len(values)}' if len(values)>30 else '')
    r['poznamky']=' | '.join(sorted(set(notes)))
    return r

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('slozka',nargs='?'); ap.add_argument('--limit-mib',type=int,default=128); args=ap.parse_args()
    raw=args.slozka or input('Zadej cestu ke složce s hrami: ').strip().strip('"')
    if not raw or args.limit_mib<1: print('Neplatná cesta nebo limit.'); return 2
    root=Path(raw).expanduser().resolve()
    if not root.is_dir(): print('Složka neexistuje.'); return 2
    pages=[]; risks=[]; total=0; errors=[]
    for folder,dirs,files in os.walk(root,followlinks=False,onerror=lambda e:errors.append(str(e))):
        dirs[:]=[d for d in dirs if not (Path(folder)/d).is_symlink() and not (getattr((Path(folder)/d).lstat(),'st_file_attributes',0)&1024)]
        for name in files:
            p=Path(folder)/name
            if p.is_symlink() or not p.is_file(): continue
            total+=1
            if p.suffix.lower() in HTML: pages.append(p)
            if p.suffix.lower() in RISK: risks.append(p.relative_to(root).as_posix())
    pages.sort(); rows=[]; groups=defaultdict(list); start=time.monotonic()
    for i,p in enumerate(pages,1):
        print(f'{i}/{len(pages)}: {p.relative_to(root)}',flush=True)
        try: r=inspect(p,root,args.limit_mib*1048576)
        except Exception as e: r={'soubor':p.relative_to(root).as_posix(),'kategorie':'CHYBA_CTENI','poznamky':str(e)}
        r['typ']='hra (podle složky)' if (root/'offline').is_dir() and p.is_relative_to(root/'offline') else ('pomocný nebo jiný HTML' if (root/'offline').is_dir() else 'neurčeno')
        rows.append(r)
        if r.get('sha256'): groups[r['sha256']].append(r['soubor'])
    base=root.parent/'html_game_inspector_2_vysledky'; out=base; n=2
    while out.exists(): out=base.with_name(base.name+'_'+str(n)); n+=1
    out.mkdir()
    fields=['soubor','typ','velikost_MiB','kategorie','externi','analytika','chybi_podstatne','chybi_doplnky','nejednoznacne','sitove_API','pristupnost','technologie','vlozena_data','webove_odkazy','sha256','poznamky']
    with (out/'hry_prehled.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,delimiter=';'); w.writeheader(); w.writerows({k: ("'"+v if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r')) else v) for k,v in r.items()} for r in rows)
    counts=Counter(r['kategorie'] for r in rows)
    lines=['# HTML Game Inspector 2.0','',f'Složka: {root}',f'Soubory: {total}; HTML: {len(rows)}; čas: {time.monotonic()-start:.1f} s','', '## Kategorie','']+[f'- {k}: {v}' for k,v in counts.most_common()]
    lines+=['','Kandidát offline není potvrzení funkčnosti. Síťové API bez konkrétní adresy není důkaz závislosti. Externí zdroje mohou být nepovinné. Přesměrování může být neaktivní. Obrázky mohou být pro hru důležité. Statická analýza není antivir.','', '## Hry podle kategorií']
    for cat in counts:
        lines+=['', '### '+cat,'']
        for r in rows:
            if r['kategorie']==cat:
                lines.append('- '+clean(r['soubor'])+' — '+r['typ'])
                for k in ('externi','analytika','chybi_podstatne','chybi_doplnky','nejednoznacne','poznamky'):
                    if r.get(k): lines.append('  - '+k+': '+r[k])
    lines+=['','## Spustitelné a skriptové soubory podle přípony','']+(['- '+clean(x) for x in risks] or ['Žádné nalezené.'])+['','## Chyby procházení','']+(errors or ['Žádné zaznamenané.'])
    (out/'vysledky.md').write_text('\n'.join(lines),encoding='utf-8')
    a=['# Indicie přístupnosti','', 'Nejde o skóre ani potvrzení přístupnosti s NVDA. Kód knihoven může obsahovat nevyužité funkce. Canvas/WebGL samy o sobě neznamenají nepřístupnost.','']
    for r in sorted(rows,key=lambda r:('syntéza řeči' not in r.get('pristupnost',''),'aria-live' not in r.get('pristupnost',''),'klávesnice' not in r.get('pristupnost',''),r['soubor'])):
        a+=['## '+clean(r['soubor']),r['typ'],r['kategorie'],'Indicie: '+(r.get('pristupnost') or 'nenalezeny'),'Technologie: '+(r.get('technologie') or 'nerozpoznány'),'']
    (out/'pristupnost.md').write_text('\n'.join(a),encoding='utf-8')
    d=['# Totožné HTML soubory (SHA-256)','']; duplicates=[v for v in groups.values() if len(v)>1]
    for i,g in enumerate(duplicates,1): d+=['## Skupina '+str(i)]+['- '+clean(x) for x in g]+['']
    if not duplicates: d.append('Žádné nalezené.')
    (out/'duplicity.md').write_text('\n'.join(d),encoding='utf-8')
    print('Hotovo. Výsledky: '+str(out)); return 0
if __name__=='__main__':
    try: sys.exit(main())
    except KeyboardInterrupt: print('\nAnalýza přerušena.'); sys.exit(130)
