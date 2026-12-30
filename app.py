import os, sqlite3
from datetime import datetime
from flask import Flask, render_template, request, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import secrets
app=Flask(__name__)
app.secret_key=os.environ['ROBERTO_SECRET_KEY']
def db():
 c=sqlite3.connect(os.path.join(os.path.dirname(__file__),'scheduler.db')); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,password TEXT); CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, owner TEXT, title TEXT, start TEXT, end TEXT);')
@app.get('/')
def index():
 session.setdefault('csrf',secrets.token_hex(32)); return render_template('index.html',csrf=session['csrf'])
@app.route('/api/<action>',methods=['GET','POST'])
def api(action):
 u=session.get('user'); admin=u=='vaimo'; d=request.get_json(silent=True) or {}
 def err(s): return jsonify(error=s),400
 if request.method=='POST' and request.headers.get('X-CSRF')!=session.get('csrf'): return err('Virheellinen istunto')
 with db() as c:
  if action=='state': return jsonify(user=u,admin=admin,bookings=[dict(r) for r in c.execute('SELECT * FROM bookings ORDER BY start')] if u else [])
  if request.method!='POST': return err('POST required')
  if action in ('login','register'):
   n=str(d.get('name','')).strip().lower(); p=str(d.get('password',''))
   if not n or len(n)>40 or len(p)<8: return err('Nimi ja vähintään 8 merkin salasana tarvitaan')
   if action=='register':
    if n=='vaimo' and (not os.getenv('WIFE_CODE') or not secrets.compare_digest(str(d.get('code','')),os.environ['WIFE_CODE'])): return err('SUDO-koodi tarvitaan')
    try: c.execute('INSERT INTO users VALUES (?,?)',(n,generate_password_hash(p)))
    except sqlite3.IntegrityError: return err('Nimi on jo käytössä')
   else:
    r=c.execute('SELECT password FROM users WHERE name=?',(n,)).fetchone()
    if not r or not check_password_hash(r[0],p): return err('Virheelliset tunnukset')
   session['user']=n; return jsonify(ok=True)
  if action=='logout': session.pop('user',None); return jsonify(ok=True)
  if not u: return err('Kirjaudu ensin')
  if action=='delete': c.execute('DELETE FROM bookings WHERE id=? AND (owner=? OR ?)',(d.get('id'),u,admin)); return jsonify(ok=True)
  if action=='book':
   try: s=datetime.fromisoformat(d['start']).strftime('%Y-%m-%dT%H:%M'); e=datetime.fromisoformat(d['end']).strftime('%Y-%m-%dT%H:%M')
   except (ValueError,KeyError,TypeError): return err('Virheellinen aika')
   t=str(d.get('title','')).strip()[:150]
   if not t or s>=e: return err('Tarkista kuvaus ja ajat')
   c.execute('BEGIN IMMEDIATE'); i=d.get('id')
   if i and not c.execute('SELECT 1 FROM bookings WHERE id=? AND (owner=? OR ?)',(i,u,admin)).fetchone(): return err('Ei oikeutta')
   overlap=c.execute('SELECT id FROM bookings WHERE start<? AND end>? AND id!=?',(e,s,i or -1)).fetchall()
   if overlap and not admin: return err('Aika on jo varattu')
   if overlap: c.executemany('DELETE FROM bookings WHERE id=?',[(r[0],) for r in overlap])
   if i: c.execute('UPDATE bookings SET title=?,start=?,end=? WHERE id=?',(t,s,e,i))
   else: c.execute('INSERT INTO bookings(owner,title,start,end) VALUES(?,?,?,?)',(u,t,s,e))
   return jsonify(ok=True)
 return err('Tuntematon toiminto')
if __name__=='__main__': app.run(port=8080)
