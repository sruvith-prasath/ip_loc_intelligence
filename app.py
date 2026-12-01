import os, sqlite3, secrets, hashlib, json, csv, io, ipaddress, re
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen
from flask import Flask, request, jsonify, render_template_string, redirect, url_for, flash, Response

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
DB = os.path.join(os.path.dirname(__file__), "ip_intelligence.db")

def now():
    return datetime.now(timezone.utc)
def ts(dt=None):
    return (dt or now()).isoformat(timespec="seconds")
def connect():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c
def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS ip_history(
          id INTEGER PRIMARY KEY, ip TEXT, city TEXT, region TEXT, country TEXT, isp TEXT,
          lat REAL, lon REAL, created TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS share_tokens(
          id INTEGER PRIMARY KEY, digest TEXT UNIQUE, expires TEXT, used INTEGER DEFAULT 0)""")
        c.execute("""CREATE TABLE IF NOT EXISTS shared_locations(
          id INTEGER PRIMARY KEY, label TEXT, lat REAL, lon REAL, accuracy REAL, created TEXT)""")

def ip_lookup(ip):
    req = Request("https://ipwho.is/" + ip, headers={"User-Agent":"IPLocationDashboard/1.0"})
    with urlopen(req, timeout=12) as r: data=json.loads(r.read().decode())
    if not data.get("success"): raise ValueError(data.get("message","Lookup failed"))
    con=data.get("connection") or {}
    return (data.get("city"),data.get("region"),data.get("country"),
            con.get("isp") or con.get("org"),data.get("latitude"),data.get("longitude"))

PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IP & Location Intelligence</title><link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>
body{margin:0;background:#08182c;color:#eef6ff;font:15px Arial}header{padding:25px 5%;background:#123456}main{max-width:1150px;margin:25px auto;padding:0 16px}
.panel,.stat{background:#123153;border:1px solid #315477;border-radius:13px;padding:19px;margin-bottom:17px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}.stat strong{display:block;font-size:28px;color:#8de2ff;margin-top:8px}
input{padding:12px;border-radius:8px;border:1px solid #55718e;background:#07182a;color:white;min-width:200px}
button,.btn{padding:11px 15px;border:0;border-radius:8px;background:#168bd0;color:white;font-weight:bold;cursor:pointer;text-decoration:none}
.green{background:#16a765}.muted{color:#b6c9dc}.notice{background:#173c5d;padding:12px;border-radius:8px;margin:12px 0}
#map{height:390px;border-radius:9px}table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:9px;border-bottom:1px solid #315477;text-align:left}
.scroll{overflow-x:auto}.row{display:flex;gap:9px;flex-wrap:wrap}.row input{flex:1}footer{text-align:center;color:#aabdd0;padding:20px}
</style></head><body><header><h1>🌐 IP & Location Intelligence Dashboard</h1><p class="muted">Public IP lookup and consent-based location sharing</p></header><main>
<div class="grid"><div class="stat">IP lookups<strong>{{ic}}</strong></div><div class="stat">Locations shared<strong>{{lc}}</strong></div><div class="stat">Countries<strong>{{cc}}</strong></div></div>
<section class="panel"><h2>🔎 Public IP lookup</h2><p class="muted">Enter a public IP address voluntarily shared with you. IP geolocation is approximate.</p>
<form method="post" action="/lookup"><div class="row"><input name="ip" placeholder="Example: 8.8.8.8" required><button>Look up IP</button></div></form>
{% for cat,msg in get_flashed_messages(with_categories=true) %}<div class="notice">{{msg}}</div>{% endfor %}</section>
<section class="panel"><h2>📍 Request a friend's location</h2><p class="muted">Create a one-time link and send it through WhatsApp. Your friend must open it, grant browser location permission, and press the share button.</p>
<button class="green" id="create">Create sharing link</button><div id="result" class="notice" hidden></div><p class="muted">Link expires after 30 minutes and can be used once.</p></section>
<section class="panel"><h2>🗺️ Consented shared locations</h2><div id="map"></div></section>
<section class="panel"><h2>IP lookup history</h2><div class="scroll"><table><tr><th>IP</th><th>City</th><th>Region</th><th>Country</th><th>ISP</th><th>Time</th></tr>
{% for r in ips %}<tr><td>{{r.ip}}</td><td>{{r.city or '—'}}</td><td>{{r.region or '—'}}</td><td>{{r.country or '—'}}</td><td>{{r.isp or '—'}}</td><td>{{r.created}}</td></tr>{% else %}<tr><td colspan="6">No lookups yet</td></tr>{% endfor %}</table></div></section>
<section class="panel"><h2>Location sharing history</h2><div class="scroll"><table><tr><th>Label</th><th>Latitude</th><th>Longitude</th><th>Accuracy (m)</th><th>Time</th></tr>
{% for r in locs %}<tr><td>{{r.label}}</td><td>{{'%.5f'|format(r.lat)}}</td><td>{{'%.5f'|format(r.lon)}}</td><td>{{r.accuracy|round|int}}</td><td>{{r.created}}</td></tr>{% else %}<tr><td colspan="5">No locations shared yet</td></tr>{% endfor %}</table></div></section>
<a class="btn" href="/export/ip.csv">Export IP CSV</a> <a class="btn" href="/export/locations.csv">Export locations CSV</a>
<div class="notice">WhatsApp calls do not reveal a friend's IP to this app. GPS coordinates are stored only after the friend knowingly approves sharing. Protect this database and do not expose the dashboard publicly without authentication.</div>
</main><footer>Leaflet / OpenStreetMap · IP lookup provider: ipwho.is</footer>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script><script>
const map=L.map('map').setView([20,0],2);L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{attribution:'© OpenStreetMap'}).addTo(map);
const pts={{points|tojson}};let ms=[];pts.forEach(p=>{let m=L.marker([p.lat,p.lon]).addTo(map).bindPopup(p.label+' · '+p.created);ms.push(m)});if(ms.length)map.fitBounds(L.featureGroup(ms).getBounds().pad(.2));
document.getElementById('create').onclick=async()=>{let b=document.getElementById('create'),o=document.getElementById('result');b.disabled=true;try{let r=await fetch('/api/share',{method:'POST'}),d=await r.json();if(!r.ok)throw Error(d.error);o.hidden=false;o.innerHTML='';let inp=document.createElement('input');inp.value=d.url;inp.readOnly=true;inp.style.width='98%';o.appendChild(inp);let a=document.createElement('a');a.className='btn';a.target='_blank';a.rel='noopener';a.href='https://wa.me/?text='+encodeURIComponent('Please open this link if you agree to share your current location: '+d.url);a.textContent='Share via WhatsApp';o.appendChild(a);let c=document.createElement('button');c.textContent='Copy link';c.onclick=()=>navigator.clipboard.writeText(d.url);o.appendChild(c)}catch(e){o.hidden=false;o.textContent=e.message}finally{b.disabled=false}};
</script></body></html>"""

SHARE = r"""<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Share location</title>
<style>body{background:#08182c;color:white;font:16px Arial;padding:7% 4%}.card{max-width:520px;margin:auto;background:#123153;padding:25px;border-radius:14px}input,button{padding:12px;border-radius:8px;margin:8px 0}input{width:95%}button{background:#16a765;color:white;border:0;font-weight:bold}.muted{color:#bdd0e4}</style>
<div class="card"><h2>📍 Share your current location</h2><p>This page asks your browser for location permission. Nothing is sent unless you grant permission and press the button.</p><p class="muted">One-time link expires: {{expiry}}. You can decline or close this page.</p>
<label>Optional name/label</label><input id="label" maxlength="60" placeholder="Friend"><br><button id="go">I agree — share my location</button><p id="status">Your location has not been shared.</p></div>
<script>document.getElementById('go').onclick=()=>{let b=document.getElementById('go'),s=document.getElementById('status');if(!navigator.geolocation){s.textContent='Geolocation is not supported';return}b.disabled=true;s.textContent='Waiting for permission...';navigator.geolocation.getCurrentPosition(async p=>{try{let r=await fetch(location.pathname+'/submit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({lat:p.coords.latitude,lon:p.coords.longitude,accuracy:p.coords.accuracy,label:document.getElementById('label').value})});let d=await r.json();if(!r.ok)throw Error(d.error);s.textContent='Location shared successfully. You may close this page.';b.textContent='Shared'}catch(e){s.textContent=e.message;b.disabled=false}},e=>{s.textContent=e.code===1?'Permission denied. Nothing was shared.':'Could not obtain location: '+e.message;b.disabled=false},{enableHighAccuracy:true,timeout:20000,maximumAge:0})};</script></html>"""

@app.route("/")
def home():
    with connect() as c:
        ips=c.execute("SELECT * FROM ip_history ORDER BY id DESC LIMIT 40").fetchall()
        locs=c.execute("SELECT * FROM shared_locations ORDER BY id DESC LIMIT 40").fetchall()
        ic=c.execute("SELECT COUNT(*) FROM ip_history").fetchone()[0]
        lc=c.execute("SELECT COUNT(*) FROM shared_locations").fetchone()[0]
        cc=c.execute("SELECT COUNT(DISTINCT country) FROM ip_history WHERE country!=''").fetchone()[0]
    points=[dict(lat=r["lat"],lon=r["lon"],label=r["label"],created=r["created"]) for r in locs]
    return render_template_string(PAGE,ips=ips,locs=locs,ic=ic,lc=lc,cc=cc,points=points)

@app.post("/lookup")
def lookup():
    try:
        parsed=ipaddress.ip_address(request.form.get("ip","").strip())
        if not parsed.is_global: raise ValueError("Please enter a public globally routable IP.")
        city,region,country,isp,lat,lon=ip_lookup(str(parsed))
        with connect() as c:
            c.execute("INSERT INTO ip_history(ip,city,region,country,isp,lat,lon,created) VALUES(?,?,?,?,?,?,?,?)",
                      (str(parsed),city,region,country,isp,lat,lon,ts()))
        flash(f"Lookup successful: {city}, {country}. Location is approximate.","ok")
    except Exception as e: flash(str(e),"error")
    return redirect("/")

@app.post("/api/share")
def create_share():
    token=secrets.token_urlsafe(32); digest=hashlib.sha256(token.encode()).hexdigest()
    expiry=now()+timedelta(minutes=30)
    with connect() as c: c.execute("INSERT INTO share_tokens(digest,expires,used) VALUES(?,?,0)",(digest,ts(expiry)))
    return jsonify(url=request.host_url.rstrip("/")+"/share/"+token,expires=ts(expiry))

def valid_token(token):
    digest=hashlib.sha256(token.encode()).hexdigest()
    with connect() as c: row=c.execute("SELECT * FROM share_tokens WHERE digest=?",(digest,)).fetchone()
    if not row: return None,"Invalid sharing link"
    if row["used"]: return None,"This one-time link has already been used"
    if now()>datetime.fromisoformat(row["expires"]): return None,"Sharing link expired"
    return row,None

@app.get("/share/<token>")
def share_page(token):
    row,err=valid_token(token)
    if err: return render_template_string("<h2>{{e}}</h2>",e=err),410
    return render_template_string(SHARE,expiry=datetime.fromisoformat(row["expires"]).strftime("%Y-%m-%d %H:%M UTC"))

@app.post("/share/<token>/submit")
def submit(token):
    row,err=valid_token(token)
    if err: return jsonify(error=err),410
    d=request.get_json(silent=True) or {}
    try:
        lat=float(d["lat"]);lon=float(d["lon"]);acc=float(d.get("accuracy") or 0)
        if not(-90<=lat<=90 and -180<=lon<=180 and 0<=acc<=100000): raise ValueError()
    except Exception: return jsonify(error="Invalid location data"),400
    label=re.sub(r"[\x00-\x1f\x7f]","",str(d.get("label") or "Friend"))[:60] or "Friend"
    with connect() as c:
        cur=c.execute("UPDATE share_tokens SET used=1 WHERE id=? AND used=0",(row["id"],))
        if cur.rowcount!=1: return jsonify(error="Link already used"),410
        c.execute("INSERT INTO shared_locations(label,lat,lon,accuracy,created) VALUES(?,?,?,?,?)",(label,lat,lon,acc,ts()))
    return jsonify(success=True)

@app.get("/export/ip.csv")
def export_ip():
    with connect() as c: rows=c.execute("SELECT ip,city,region,country,isp,lat,lon,created FROM ip_history ORDER BY id DESC").fetchall()
    out=io.StringIO();w=csv.writer(out);w.writerow(["IP","City","Region","Country","ISP","Latitude","Longitude","Time UTC"])
    w.writerows([tuple(r) for r in rows])
    return Response(out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=ip_history.csv"})

@app.get("/export/locations.csv")
def export_locations():
    with connect() as c: rows=c.execute("SELECT label,lat,lon,accuracy,created FROM shared_locations ORDER BY id DESC").fetchall()
    out=io.StringIO();w=csv.writer(out);w.writerow(["Label","Latitude","Longitude","Accuracy metres","Time UTC"]);w.writerows([tuple(r) for r in rows])
    return Response(out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=shared_locations.csv"})

if __name__=="__main__":
    init_db()
    print("Open http://127.0.0.1:5000")
    app.run(host="127.0.0.1",port=5000,debug=False)
