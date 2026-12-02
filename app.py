import os,sqlite3,random,time,secrets,requests
from functools import wraps
from flask import Flask,g,render_template,request,redirect,session,jsonify,url_for,abort,send_from_directory
from authlib.integrations.flask_client import OAuth
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename
E=os.environ.get
BASE=os.path.dirname(os.path.abspath(__file__))
app=Flask(__name__,template_folder=BASE,static_folder=None);app.secret_key=E("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=8*1024*1024)
PUBLIC={"style.css","qris.jpg"}
@app.route("/static/<name>")
def static_files(name):
    if name not in PUBLIC:abort(404)
    return send_from_directory(BASE,name)
oauth=OAuth(app)
oauth.register("google",client_id=E("GOOGLE_CLIENT_ID"),client_secret=E("GOOGLE_CLIENT_SECRET"),
 server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",client_kwargs={"scope":"openid email profile"})
OWNER=E("OWNER_WA","6281271303108")
PLANS={"free":dict(name="Free",price=0,limit=10,coding=False,smart=False),
"pelajar":dict(name="Pelajar",price=15000,limit=100,coding=False,smart=True),
"basic":dict(name="Basic",price=25000,limit=150,coding=True,smart=False),
"pro":dict(name="Pro",price=60000,limit=500,coding=True,smart=True),
"ultra":dict(name="Ultra",price=120000,limit=1500,coding=True,smart=True),
"ultimate":dict(name="Ultimate",price=250000,limit=99999,coding=True,smart=True)}
UP=os.path.join(BASE,"uploads");os.makedirs(UP,exist_ok=True)
DBF=os.path.join(BASE,"quickai.db")
def db():
    if "db" not in g:
        g.db=sqlite3.connect(DBF);g.db.row_factory=sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(e):
    d=g.pop("db",None)
    if d:d.close()
c=sqlite3.connect(DBF);c.executescript("""
create table if not exists users(id integer primary key,email text unique,phone text unique,name text,plan text default 'free',plan_until integer,student integer default 0);
create table if not exists otp(phone text,code text,exp integer,tries integer default 0);
create table if not exists chats(id integer primary key,user_id integer,mode text,title text,ts integer);
create table if not exists msgs(id integer primary key,chat_id integer,user_id integer,role text,content text,ts integer);
create table if not exists usage(user_id integer,day text,n integer,primary key(user_id,day));
create table if not exists orders(id integer primary key,user_id integer,plan text,amount integer,proof text,status text default 'pending',ts integer);
create table if not exists students(id integer primary key,user_id integer,fullname text,school text,nisn text,card text,status text default 'pending',ts integer);
create table if not exists requests(id integer primary key,user_id integer,text text,ts integer);
""");c.commit();c.close()
def me():
    if session.get("admin"):return None
    u=session.get("uid")
    return db().execute("select * from users where id=?",(u,)).fetchone() if u else None
def plan_of(u):
    if u["plan"]!="free" and u["plan_until"] and u["plan_until"]<time.time():return "free"
    return u["plan"]
def login_req(f):
    @wraps(f)
    def w(*a,**k):
        return f(*a,**k) if me() else redirect("/login")
    return w
def admin_req(f):
    @wraps(f)
    def w(*a,**k):
        return f(*a,**k) if session.get("admin") else redirect("/admin/login")
    return w
def csrf():
    if "csrf" not in session:session["csrf"]=secrets.token_hex(16)
    return session["csrf"]
app.jinja_env.globals.update(csrf=csrf,PLANS=PLANS,OWNER=OWNER)
@app.before_request
def chk():
    if request.method=="POST":
        t=request.headers.get("X-CSRF") or request.form.get("csrf")
        if not t or t!=session.get("csrf"):abort(403)
@app.route("/")
def home():return render_template("index.html",u=me())
@app.route("/login")
def login():return render_template("login.html")
@app.route("/auth/google")
def gl():return oauth.google.authorize_redirect(url_for("gcb",_external=True))
@app.route("/auth/google/callback")
def gcb():
    i=oauth.google.authorize_access_token()["userinfo"]
    if not i.get("email_verified"):abort(400)
    d=db();u=d.execute("select * from users where email=?",(i["email"],)).fetchone()
    if not u:
        d.execute("insert into users(email,name) values(?,?)",(i["email"],i.get("name")));d.commit()
        u=d.execute("select * from users where email=?",(i["email"],)).fetchone()
    session.clear();session["uid"]=u["id"];return redirect("/app")
def norm(p):
    p="".join(ch for ch in p if ch.isdigit())
    if p.startswith("0"):p="62"+p[1:]
    return p if 10<=len(p)<=15 else None
@app.post("/auth/wa/send")
def wasend():
    p=norm(request.form.get("phone",""))
    if not p:return jsonify(error="Nomor tidak valid"),400
    d=db();r=d.execute("select exp from otp where phone=?",(p,)).fetchone()
    if r and r["exp"]-240>time.time():return jsonify(error="Tunggu 60 detik"),429
    code=f"{random.SystemRandom().randrange(1000000):06d}"
    d.execute("delete from otp where phone=?",(p,));d.execute("insert into otp values(?,?,?,0)",(p,code,int(time.time())+300));d.commit()
    r=requests.post("https://api.fonnte.com/send",headers={"Authorization":E("FONNTE_TOKEN","")},
      data={"target":p,"message":f"Kode OTP Quick AI: {code}\nBerlaku 5 menit. Jangan bagikan ke siapa pun."},timeout=15)
    return jsonify(ok=True) if r.ok else (jsonify(error="Gagal kirim WA"),502)
@app.post("/auth/wa/verify")
def waverify():
    p=norm(request.form.get("phone",""));c=request.form.get("code","").strip();d=db()
    r=d.execute("select * from otp where phone=?",(p,)).fetchone()
    if not r or r["exp"]<time.time() or r["tries"]>=5:return jsonify(error="OTP kedaluwarsa"),400
    if not secrets.compare_digest(r["code"],c):
        d.execute("update otp set tries=tries+1 where phone=?",(p,));d.commit();return jsonify(error="OTP salah"),400
    d.execute("delete from otp where phone=?",(p,))
    u=d.execute("select * from users where phone=?",(p,)).fetchone()
    if not u:
        d.execute("insert into users(phone,name) values(?,?)",(p,"User "+p[-4:]));d.commit()
        u=d.execute("select * from users where phone=?",(p,)).fetchone()
    d.commit();session.clear();session["uid"]=u["id"];return jsonify(ok=True)
@app.route("/logout",methods=["GET","POST"])
def logout():session.clear();return redirect("/")
@app.route("/app")
@login_req
def appp():
    u=me();return render_template("app.html",u=u,P=PLANS[plan_of(u)])
SYS={"chat":"Kamu Quick AI, asisten cepat dan ramah. Jawab dalam bahasa user.",
"code":"Kamu Quick AI Coding. Buat website lengkap dalam SATU file HTML (CSS & JS inline) di dalam blok ```html. Mobile-first. Jelaskan singkat di luar blok.",
"belajar":"Kamu guru Quick AI untuk pelajar. Jelaskan langkah demi langkah, sederhana, dengan contoh, lalu beri 1 soal latihan. Akurat."}
def gemini(model,system,hist,text):
    cs=[{"role":"user" if h["role"]=="user" else "model","parts":[{"text":h["content"]}]} for h in hist]
    cs.append({"role":"user","parts":[{"text":text}]})
    r=requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
      headers={"x-goog-api-key":E("GEMINI_API_KEY","")},json={"system_instruction":{"parts":[{"text":system}]},"contents":cs},timeout=120)
    return r.json()["candidates"][0]["content"]["parts"][0]["text"]
@app.post("/api/send")
@login_req
def send():
    u=me();d=db();P=PLANS[plan_of(u)]
    mode=request.form.get("mode","chat");text=request.form.get("text","").strip()[:8000]
    if not text or mode not in SYS:abort(400)
    if mode=="code" and not P["coding"]:return jsonify(error="Mode coding butuh paket Basic ke atas"),403
    if mode=="belajar" and not (u["student"] and P["smart"]):return jsonify(error="Mode belajar butuh verifikasi pelajar & paket Pelajar/Pro+"),403
    day=time.strftime("%Y-%m-%d")
    n=d.execute("select n from usage where user_id=? and day=?",(u["id"],day)).fetchone()
    if n and n["n"]>=P["limit"]:return jsonify(error="Batas harian habis, upgrade paket"),429
    cid=request.form.get("chat_id",type=int)
    if cid:
        if not d.execute("select 1 from chats where id=? and user_id=?",(cid,u["id"])).fetchone():abort(404)
    else:
        cid=d.execute("insert into chats(user_id,mode,title,ts) values(?,?,?,?)",(u["id"],mode,text[:40],int(time.time()))).lastrowid
    hist=[dict(x) for x in d.execute("select role,content from msgs where chat_id=? and user_id=? order by id desc limit 20",(cid,u["id"]))][::-1]
    model=E("GEMINI_MODEL_SMART","gemini-2.5-pro") if P["smart"] else E("GEMINI_MODEL_FAST","gemini-2.5-flash")
    try:ans=gemini(model,SYS[mode],hist,text)
    except Exception:return jsonify(error="AI sedang sibuk, coba lagi"),502
    t=int(time.time())
    d.execute("insert into msgs(chat_id,user_id,role,content,ts) values(?,?,?,?,?)",(cid,u["id"],"user",text,t))
    d.execute("insert into msgs(chat_id,user_id,role,content,ts) values(?,?,?,?,?)",(cid,u["id"],"assistant",ans,t))
    d.execute("insert into usage values(?,?,1) on conflict(user_id,day) do update set n=n+1",(u["id"],day));d.commit()
    return jsonify(chat_id=cid,answer=ans)
@app.route("/pricing")
@login_req
def pricing():return render_template("pricing.html",u=me())
def save(f):
    if not f or not f.filename.lower().endswith((".jpg",".jpeg",".png")):return None
    fn=secrets.token_hex(12)+"_"+secure_filename(f.filename);f.save(os.path.join(UP,fn));return fn
@app.post("/order")
@login_req
def order():
    p=request.form.get("plan");fn=save(request.files.get("proof"))
    if p not in PLANS or p=="free" or not fn:return "Data tidak valid (bukti JPG/PNG)",400
    d=db();d.execute("insert into orders(user_id,plan,amount,proof,ts) values(?,?,?,?,?)",(me()["id"],p,PLANS[p]["price"],fn,int(time.time())));d.commit()
    return redirect("/status")
@app.route("/student",methods=["GET","POST"])
@login_req
def student():
    if request.method=="POST":
        fn=save(request.files.get("card"))
        if not fn:return "Upload foto kartu pelajar JPG/PNG",400
        d=db();d.execute("insert into students(user_id,fullname,school,nisn,card,ts) values(?,?,?,?,?,?)",(me()["id"],request.form["fullname"][:100],request.form["school"][:100],request.form["nisn"][:20],fn,int(time.time())));d.commit()
        return redirect("/status")
    return render_template("student.html",u=me())
@app.route("/status")
@login_req
def status():
    d=db();u=me()
    return render_template("status.html",u=u,orders=d.execute("select * from orders where user_id=? order by id desc",(u["id"],)).fetchall(),
     st=d.execute("select * from students where user_id=? order by id desc",(u["id"],)).fetchall())
@app.route("/request",methods=["GET","POST"])
@login_req
def reqf():
    if request.method=="POST":
        d=db();d.execute("insert into requests(user_id,text,ts) values(?,?,?)",(me()["id"],request.form["text"][:1000],int(time.time())));d.commit();return redirect("/app")
    return render_template("request.html",u=me())
@app.route("/admin/login",methods=["GET","POST"])
def alogin():
    if request.method=="POST":
        h=E("ADMIN_PASSWORD_HASH")
        if h and request.form.get("email","").lower()==E("ADMIN_EMAIL","").lower() and check_password_hash(h,request.form.get("password","")):
            session.clear();session["admin"]=True;return redirect("/admin")
        time.sleep(2);return "Login gagal",401
    return render_template("alogin.html")
@app.route("/admin")
@admin_req
def admin():
    d=db();q=lambda s:d.execute(s).fetchall()
    return render_template("admin.html",orders=q("select o.*,u.email,u.phone from orders o join users u on u.id=o.user_id order by o.id desc limit 100"),
     sts=q("select s.*,u.email,u.phone from students s join users u on u.id=s.user_id order by s.id desc limit 100"),
     reqs=q("select r.*,u.email,u.phone from requests r join users u on u.id=r.user_id order by r.id desc limit 100"),
     users=q("select * from users order by id desc limit 200"))
@app.post("/admin/order/<int:i>/<a>")
@admin_req
def aorder(i,a):
    d=db();o=d.execute("select * from orders where id=?",(i,)).fetchone()
    if a=="ok":
        d.execute("update orders set status='approved' where id=?",(i,))
        d.execute("update users set plan=?,plan_until=? where id=?",(o["plan"],int(time.time())+30*86400,o["user_id"]))
    else:d.execute("update orders set status='rejected' where id=?",(i,))
    d.commit();return redirect("/admin")
@app.post("/admin/student/<int:i>/<a>")
@admin_req
def astu(i,a):
    d=db();s=d.execute("select * from students where id=?",(i,)).fetchone()
    d.execute("update students set status=? where id=?",("approved" if a=="ok" else "rejected",i))
    if a=="ok":d.execute("update users set student=1 where id=?",(s["user_id"],))
    d.commit();return redirect("/admin")
@app.route("/admin/file/<fn>")
@admin_req
def afile(fn):return send_from_directory(UP,secure_filename(fn))
@app.after_request
def sec(r):
    r.headers["X-Content-Type-Options"]="nosniff";r.headers["X-Frame-Options"]="SAMEORIGIN";return r
if __name__=="__main__":app.run(host="0.0.0.0",port=int(E("PORT",8000)))
