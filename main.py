import hashlib, json, os, re, secrets, smtplib, sqlite3, threading, time, urllib.request
from contextlib import closing
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from langchain_core.messages import ToolMessage
from langchain_groq import ChatGroq
from pydantic import BaseModel, Field

load_dotenv()
app = FastAPI()
SESSIONS, UPLOADS = {}, Path("uploads")
UPLOADS.mkdir(exist_ok=True)

def run(sql, args=()):
    with closing(sqlite3.connect("onboard2.db")) as con, con:
        con.row_factory = sqlite3.Row
        cur = con.execute(sql, args)
        return [dict(r) for r in cur.fetchall()] if cur.description else cur.lastrowid

run("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,pw TEXT,kind TEXT,name TEXT,email TEXT,role TEXT,start TEXT,buddy TEXT DEFAULT '',feedback TEXT DEFAULT '',slot TEXT DEFAULT '')")
run("CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY,emp INTEGER,title TEXT,owner TEXT,kind TEXT,due TEXT,done INTEGER DEFAULT 0,file TEXT DEFAULT '',reminded TEXT DEFAULT '')")
run("CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY,at TEXT,text TEXT)")

def log(text):
    run("INSERT INTO log(at,text) VALUES(?,?)", (datetime.now().strftime("%d %b, %H:%M"), text))

def digest(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()

for kind in ("hr", "it"):
    pw = os.getenv(f"{kind.upper()}_PASSWORD")
    if pw:
        run("INSERT OR IGNORE INTO users(username,pw,kind,name,email) VALUES(?,?,?,?,?)",
            (kind, digest(pw), kind, kind.upper(), os.getenv(f"{kind.upper()}_EMAIL", "")))

def user(authorization: str = Header("")):
    uid = SESSIONS.get(authorization)
    if not uid:
        raise HTTPException(401, "Sign in again")
    return run("SELECT id,kind,name,email,role,start,buddy,feedback,slot FROM users WHERE id=?", (uid,))[0]

def only(u, *kinds):
    if u["kind"] not in kinds:
        raise HTTPException(403, "Not allowed")

def task(tid):
    rows = run("SELECT * FROM tasks WHERE id=?", (tid,))
    if not rows:
        raise HTTPException(404, "Task not found")
    return rows[0]

def tasks_of(emp):
    rows = run("SELECT * FROM tasks WHERE emp=?", (emp,))
    return [{**t, "overdue": not t["done"] and t["due"] < str(date.today())} for t in rows]

class Login(BaseModel):
    username: str
    password: str

class NewEmployee(Login):
    password: str = Field(min_length=8)
    name: str = Field(min_length=1)
    email: str
    role: str
    start: date
    buddy: str = ""

class Text(BaseModel):
    text: str = Field(min_length=1, max_length=1000)

@app.post("/api/login")
def login(x: Login):
    rows = run("SELECT * FROM users WHERE username=?", (x.username,))
    if not rows or not secrets.compare_digest(rows[0]["pw"], digest(x.password, rows[0]["pw"].split(":")[0])):
        raise HTTPException(401, "Wrong username or password")
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = rows[0]["id"]
    return {"token": token}

# title, owner, kind, days from joining date
BASE = [("Upload ID proof", "Employee", "doc", -5), ("Upload signed offer letter", "Employee", "doc", -5),
        ("Create email account", "IT", "", -2), ("Issue laptop", "IT", "", -1), ("Book induction session", "Employee", "slot", 0)]
EXTRA = {"Developer": [("Grant code repository access", "IT", "", 0)],
         "Accountant": [("Grant finance system access", "IT", "", 0)], "IT Support": [("Grant admin tools access", "IT", "", 1)]}

@app.post("/api/employees")
def add(x: NewEmployee, u=Depends(user)):
    only(u, "hr")
    try:
        emp = run("INSERT INTO users(username,pw,kind,name,email,role,start,buddy) VALUES(?,?,'employee',?,?,?,?,?)",
                  (x.username, digest(x.password), x.name, x.email, x.role, str(x.start), x.buddy))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already exists")
    for title, owner, kind, days in BASE + EXTRA.get(x.role, []):
        run("INSERT INTO tasks(emp,title,owner,kind,due) VALUES(?,?,?,?,?)",
            (emp, title, owner, kind, str(x.start + timedelta(days=days))))
    log(f"Checklist created for {x.name}")
    return {"ok": True}

@app.get("/api/me")
def me(u=Depends(user)):
    cols = "id,name,role,start,buddy,feedback,slot"
    where = "kind='employee'" if u["kind"] != "employee" else f"id={int(u['id'])}"
    people = [{**p, "tasks": tasks_of(p["id"])} for p in run(f"SELECT {cols} FROM users WHERE {where}")]
    return {"user": u, "people": people, "log": run("SELECT * FROM log ORDER BY id DESC LIMIT 50") if u["kind"] == "hr" else []}

@app.post("/api/tasks/{tid}/done")
def done(tid: int, u=Depends(user)):
    t = task(tid)
    if t["kind"] == "doc":
        only(u, "hr")
        if not t["file"]:
            raise HTTPException(400, "No document uploaded")
    elif t["kind"] == "slot" or t["owner"].lower() != u["kind"]:
        raise HTTPException(403, "Not allowed")
    run("UPDATE tasks SET done=1 WHERE id=?", (tid,))
    log(f"Completed: {t['title']} (employee {t['emp']})")
    return {"ok": True}

@app.post("/api/tasks/{tid}/file")
def upload(tid: int, file: UploadFile = File(...), u=Depends(user)):
    t = task(tid)
    ext = Path(file.filename or "").suffix.lower()
    data = file.file.read(5_000_001)
    if t["emp"] != u["id"] or t["kind"] != "doc" or t["done"]:
        raise HTTPException(403, "Not allowed")
    if ext not in (".pdf", ".png", ".jpg", ".jpeg") or len(data) > 5_000_000:
        raise HTTPException(400, "Use a PDF or image under 5 MB")
    name = secrets.token_hex(12) + ext
    (UPLOADS / name).write_bytes(data)
    run("UPDATE tasks SET file=? WHERE id=?", (name, tid))
    log(f"Uploaded: {t['title']} (employee {t['emp']})")
    return {"ok": True}

@app.get("/api/tasks/{tid}/file")
def download(tid: int, u=Depends(user)):
    t = task(tid)
    if u["kind"] != "hr" and t["emp"] != u["id"]:
        raise HTTPException(403, "Not allowed")
    if not t["file"]:
        raise HTTPException(404, "No document")
    return FileResponse(UPLOADS / t["file"], filename=t["file"])

@app.post("/api/book")
def book(x: Text, u=Depends(user)):
    only(u, "employee")
    try:
        when = datetime.fromisoformat(x.text)
    except ValueError:
        raise HTTPException(400, "Choose a date and time")
    run("UPDATE users SET slot=? WHERE id=?", (when.isoformat(), u["id"]))
    run("UPDATE tasks SET done=1 WHERE emp=? AND kind='slot'", (u["id"],))
    log(f"{u['name']} booked induction: {when:%d %b %H:%M}")
    return {"ok": True}

@app.get("/api/calendar")
def calendar(u=Depends(user)):
    if not u["slot"]:
        raise HTTPException(404, "No booking")
    a = datetime.fromisoformat(u["slot"])
    stamp = "%Y%m%dT%H%M%S"
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//onboard//EN", "BEGIN:VEVENT", f"UID:induction-{u['id']}@onboard",
             f"DTSTAMP:{datetime.utcnow().strftime(stamp)}Z", f"DTSTART:{a.strftime(stamp)}",
             f"DTEND:{(a + timedelta(hours=1)).strftime(stamp)}", "SUMMARY:Induction", "END:VEVENT", "END:VCALENDAR"]
    return Response("\r\n".join(lines), media_type="text/calendar")

@app.post("/api/feedback")
def feedback(x: Text, u=Depends(user)):
    only(u, "employee")
    run("UPDATE users SET feedback=? WHERE id=?", (x.text, u["id"]))
    log(f"Feedback received from {u['name']}")
    return {"ok": True}

def notify(t):
    person = run("SELECT * FROM users WHERE id=?", (t["emp"],))[0]
    to = person["email"] if t["owner"] == "Employee" else os.getenv(f"{t['owner'].upper()}_EMAIL", "")
    text = f"Pending: {t['title']} for {person['name']}, due {t['due']}"
    sent = []
    try:
        if os.getenv("SMTP_HOST") and to:
            m = EmailMessage()
            m["Subject"], m["From"], m["To"] = "Onboarding reminder", os.getenv("SMTP_USER"), to
            m.set_content(text)
            with smtplib.SMTP(os.getenv("SMTP_HOST"), 587, timeout=15) as s:
                s.starttls()
                s.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASSWORD"))
                s.send_message(m)
            sent.append("email")
        if os.getenv("WEBHOOK_URL"):  # Slack or Teams
            req = urllib.request.Request(os.getenv("WEBHOOK_URL"), json.dumps({"text": text}).encode(), {"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=15)
            sent.append("chat")
    except Exception as err:
        log(f"Reminder failed: {err}")
        return "Sending failed"
    run("UPDATE tasks SET reminded=? WHERE id=?", (str(date.today()), t["id"]))
    result = f"Reminder ({', '.join(sent) or 'simulated'}): {text}"
    log(result)
    return result

def daily():
    while True:
        soon = str(date.today() + timedelta(days=1))
        for t in run("SELECT * FROM tasks WHERE done=0 AND due<=? AND reminded<>?", (soon, str(date.today()))):
            notify(t)
        time.sleep(3600)

threading.Thread(target=daily, daemon=True).start()

def policy(question):
    words = set(re.findall(r"\w{4,}", question.lower()))
    parts = Path("policies.md").read_text(encoding="utf-8").split("\n## ")[1:]
    scored = sorted(parts, key=lambda p: -len(words & set(re.findall(r"\w{4,}", p.lower()))))
    return scored[:2]

def tool(name, desc, props):
    return {"type": "function", "function": {"name": name, "description": desc,
            "parameters": {"type": "object", "properties": props, "required": list(props)}}}

TOOLS = [tool("list_tasks", "Current checklist with due dates", {}),
         tool("search_policy", "Search the company handbook", {"question": {"type": "string"}}),
         tool("send_reminder", "Remind the owner of a pending task", {"task_id": {"type": "integer"}})]

@app.post("/api/chat")
def chat(x: Text, u=Depends(user)):
    only(u, "employee")
    msgs = [{"role": "system", "content": f"You are an AI onboarding assistant for {u['name']}, {u['role']}, joining {u['start']}. "
             f"Buddy: {u['buddy'] or 'not assigned'}. Today is {date.today()}. Check tools before answering. For policy questions, "
             "use only search_policy and name the section as the source. If it is not there, say to ask HR. Plain text, brief."},
            {"role": "user", "content": x.text}]
    try:
        model = ChatGroq(model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")).bind_tools(TOOLS)
        for _ in range(6):
            m = model.invoke(msgs)
            if not m.tool_calls:
                return {"reply": m.content}
            msgs.append(m)
            for c in m.tool_calls:
                mine = tasks_of(u["id"])
                if c["name"] == "list_tasks":
                    out = mine
                elif c["name"] == "search_policy":
                    out = policy(c["args"].get("question", ""))
                else:
                    t = next((t for t in mine if t["id"] == c["args"].get("task_id") and not t["done"]), None)
                    out = "No such pending task" if not t else "Already reminded today" if t["reminded"] == str(date.today()) else notify(t)
                msgs.append(ToolMessage(content=json.dumps(out), tool_call_id=c["id"]))
    except Exception as err:
        raise HTTPException(502, f"Assistant failed: {err}")
    return {"reply": "Please ask HR."}

@app.get("/")
def home():
    return FileResponse("index.html")
