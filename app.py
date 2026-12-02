import os, re, threading, time, secrets, hmac, ipaddress
from pathlib import Path
from urllib.parse import quote
import requests
from flask import Flask, request, render_template, redirect, url_for, abort, session, flash
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name('.env'))
ROOT = os.getenv('NFS_BASE_URL', 'http://192.168.17.10:8077/manage/').rstrip('/') + '/'
HOST = os.getenv('FLASK_HOST', '127.0.0.1')
PASSWORD = os.getenv('LIST_PASSWORD', '')
USERNAME = os.getenv('LIST_USER', 'admin')
if HOST not in ('127.0.0.1', 'localhost', '::1') and not PASSWORD:
    raise RuntimeError('Set LIST_PASSWORD before exposing the application on the network')
app = Flask(__name__)
app.secret_key = os.getenv('LIST_SESSION_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', MAX_CONTENT_LENGTH=1024*1024)
lock = threading.RLock()
DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.I | re.ASCII)

def valid_name(name):
    return isinstance(name, str) and bool(re.fullmatch(r'[^/\\\x00-\x1f]+\.txt', name))

def http(method, name='', **kwargs):
    if name and not valid_name(name):
        raise RuntimeError('Invalid filename')
    try:
        r = requests.request(method, ROOT + quote(name, safe=''), timeout=(5, 25), allow_redirects=False, **kwargs)
        if not 200 <= r.status_code < 300:
            raise RuntimeError(f'{method} {name or ROOT}: HTTP {r.status_code}')
        return r
    except requests.RequestException as exc:
        raise RuntimeError(str(exc)) from exc

def files():
    try:
        items = http('GET').json()
        if not isinstance(items, list): raise ValueError('Expected a JSON array')
        return [Path(n) for n in sorted({i['name'] for i in items if isinstance(i, dict) and i.get('type') == 'file' and valid_name(i.get('name'))})]
    except (ValueError, KeyError) as exc:
        raise RuntimeError('Invalid directory JSON') from exc

def path_for(name):
    if not valid_name(name): abort(404)
    return Path(name)

def normalize(lines):
    result = []
    seen = set()
    def add(line):
        if line not in seen:
            seen.add(line); result.append(line)
    for line in lines:
        line = line.strip()
        if not line: continue
        base = line[2:] if line.startswith('*.') else line
        if DOMAIN.fullmatch(base):
            base = base.lower()
            add(base)
            add('*.' + base)
        else:
            add(line)
    return result

def update(p, add=None, remove=None):
    with lock:
        original = http('GET', p.name).content
        lines = normalize(original.decode('utf-8-sig').splitlines())
        if remove is not None:
            remove = remove.strip()
            base = remove[2:] if remove.startswith('*.') else remove
            targets = {base.lower(), '*.' + base.lower()} if DOMAIN.fullmatch(base) else {remove}
            lines = [line for line in lines if line not in targets]
        if add: lines.extend(add.splitlines())
        lines = normalize(lines)
        new = ('\n'.join(lines) + ('\n' if lines else '')).encode('utf-8')
        if new != original:
            # Best-effort conflict detection; stock WebDAV does not guarantee CAS.
            if http('GET', p.name).content != original:
                raise RuntimeError('File changed externally; retry the operation')
            http('PUT', p.name, data=new, headers={'Content-Type':'text/plain; charset=utf-8'})
        return lines

@app.before_request
def protect():
    if PASSWORD:
        auth = request.authorization
        if not auth or not hmac.compare_digest((auth.username or '').encode(), USERNAME.encode()) or not hmac.compare_digest((auth.password or '').encode(), PASSWORD.encode()):
            return 'Authentication required', 401, {'WWW-Authenticate':'Basic realm="NFS List Manager"'}
    if 'csrf' not in session: session['csrf'] = secrets.token_hex(32)
    if request.method == 'POST' and not hmac.compare_digest(request.form.get('csrf',''), session['csrf']): abort(403)



def kind(line):
    if line.startswith('*.') and DOMAIN.fullmatch(line[2:]): return 'Wildcard'
    if DOMAIN.fullmatch(line): return 'Domain'
    try:
        ipaddress.ip_network(line, strict=False)
        return 'IP / CIDR'
    except ValueError:
        return 'Other'

@app.get('/')
def index():
    connected = True
    try: names = [p.name for p in files()]
    except RuntimeError as e:
        flash(str(e), 'error'); names = []; connected = False
    selected = request.args.get('file') or (names[0] if names else None)
    if selected not in names: selected = names[0] if names else None
    lines = []
    if selected:
        try: lines = update(path_for(selected))
        except (OSError, UnicodeError, RuntimeError) as e:
            flash(f'Automatic cleanup failed: {e}. Attempting read-only display.', 'error')
            try: lines = http('GET', selected).content.decode('utf-8-sig').splitlines()
            except (OSError, UnicodeError, RuntimeError) as read_error:
                flash(f'Cannot read file: {read_error}', 'error')
    q = request.args.get('q','')
    matches = [x for x in lines if q.lower() in x.lower()]
    size = request.args.get('size',100,type=int)
    if size not in (25,50,100,250): size=100
    pages = max(1,(len(matches)+size-1)//size)
    page = max(1,min(pages,request.args.get('page',1,type=int)))
    offset = (page-1)*size
    return render_template("index.html",root=ROOT,names=names,selected=selected,total=len(lines),matched=len(matches),lines=matches[offset:offset+size],q=q,page=page,pages=pages,size=size,offset=offset,kind=kind,wildcard_count=sum(kind(x)=='Wildcard' for x in lines),ip_count=sum(kind(x)=='IP / CIDR' for x in lines),connected=connected,monitoring=os.getenv('LIST_MONITOR','false').lower()=='true')

@app.post('/edit/<name>')
def edit(name):
    try:
        update(path_for(name),add=request.form.get('entries'),remove=request.form.get('remove'))
        flash('Changes saved successfully.', 'success')
    except (OSError, UnicodeError, RuntimeError) as e: flash(f'Changes not saved: {e}', 'error')
    return redirect(url_for('index',file=name,q=request.form.get('q',''),size=request.form.get('size',100),page=request.form.get('page',1)))

def monitor():
    while True:
        try:
            for p in files():
                try: update(p)
                except (RuntimeError, UnicodeError) as exc: app.logger.error('%s: %s', p.name, exc)
        except RuntimeError as exc: app.logger.error('%s', exc)
        time.sleep(10)

if os.getenv('LIST_MONITOR', 'false').lower() == 'true':
    threading.Thread(target=monitor, daemon=True, name='list-monitor').start()

if __name__ == '__main__':
    app.run(host=HOST, port=int(os.getenv('FLASK_PORT', '8080')), debug=True)
