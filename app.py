"""
Student Management System
-------------------------
A web-based application to manage students, courses, attendance, marks and reports.
Stack: Python (Flask) + SQLite + HTML/CSS.

Run:   python app.py        then open  http://127.0.0.1:5000
Login: admin / admin123   (Administrator)    teacher / teacher123   (Teacher)
"""
import csv
import io
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)
DB_PATH = os.path.join(INSTANCE_DIR, "students.db")
SECRET_PATH = os.path.join(INSTANCE_DIR, "secret.key")

# Set SEED_DEMO=0 in the environment to start with an empty database (only users + courses).
SEED_DEMO = os.environ.get("SEED_DEMO", "1") == "1"


def load_secret_key():
    """Keep one secret key on disk so login sessions survive a restart."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    if not os.path.exists(SECRET_PATH):
        with open(SECRET_PATH, "w") as f:
            f.write(secrets.token_hex(32))
    with open(SECRET_PATH) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),   # session expires after inactivity
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('Administrator','Teacher'))
);
CREATE TABLE IF NOT EXISTS courses(
    course_id INTEGER PRIMARY KEY AUTOINCREMENT,
    course_name TEXT UNIQUE NOT NULL,
    duration TEXT
);
CREATE TABLE IF NOT EXISTS subjects(
    subject_id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_name TEXT NOT NULL,
    course_id INTEGER NOT NULL REFERENCES courses(course_id),
    UNIQUE(subject_name, course_id)
);
CREATE TABLE IF NOT EXISTS students(
    student_id INTEGER PRIMARY KEY AUTOINCREMENT,
    roll_no TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    dob TEXT,
    email TEXT,
    phone TEXT,
    course_id INTEGER NOT NULL REFERENCES courses(course_id),
    status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Inactive','Passed Out'))
);
CREATE TABLE IF NOT EXISTS attendance(
    attendance_id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(student_id),
    subject_id INTEGER NOT NULL REFERENCES subjects(subject_id),
    date TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('Present','Absent')),
    UNIQUE(student_id, subject_id, date)
);
CREATE TABLE IF NOT EXISTS marks(
    marks_id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(student_id),
    subject_id INTEGER NOT NULL REFERENCES subjects(subject_id),
    exam_type TEXT NOT NULL,
    marks_obtained REAL NOT NULL,
    max_marks REAL NOT NULL,
    UNIQUE(student_id, subject_id, exam_type)
);
"""

EXAMS = ["Mid Term", "Final", "Internal Test"]
STATUSES = ["Active", "Inactive", "Passed Out"]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def q(sql, args=(), one=False):
    """Run a parameterised SELECT (parameters prevent SQL injection)."""
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        con.executemany(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
            [("ayush", generate_password_hash("ayush12345"), "Administrator"),
             ("teacher", generate_password_hash("teacher123"), "Teacher")])
        con.executemany("INSERT INTO courses(course_name,duration) VALUES(?,?)",
                        [("B.Sc. Computer Science", "3 Years"), ("BCA", "3 Years")])
        con.executemany("INSERT INTO subjects(subject_name,course_id) VALUES(?,?)", [
            ("Python Programming", 1), ("Database Management Systems", 1),
            ("Web Technologies", 1), ("Data Structures", 1),
            ("Computer Fundamentals", 2), ("Programming in C", 2)])
        if SEED_DEMO:
            seed_demo(con)
    con.commit()
    con.close()


def seed_demo(con):
    import random
    rnd = random.Random(7)
    names = ["Aarav Sharma", "Riya Verma", "Kunal Singh", "Neha Gupta", "Rohan Mehta",
             "Priya Joshi", "Aditya Rawat", "Sneha Negi", "Mohit Bisht", "Anjali Thakur"]
    for i, name in enumerate(names, 1):
        cid = 1 if i <= 8 else 2
        roll = f"{'BSC' if cid == 1 else 'BCA'}26{i:03d}"
        con.execute(
            "INSERT INTO students(roll_no,full_name,dob,email,phone,course_id,status) VALUES(?,?,?,?,?,?,?)",
            (roll, name, f"200{rnd.randint(4, 6)}-0{rnd.randint(1, 9)}-1{rnd.randint(0, 9)}",
             f"{name.split()[0].lower()}@example.com", f"98765432{i:02d}", cid, "Active"))
    days = ["2026-11-02", "2026-11-03", "2026-11-04", "2026-11-05", "2026-11-06",
            "2026-11-09", "2026-11-10", "2026-11-11", "2026-11-12", "2026-11-13"]
    for sid in range(1, 9):
        for sub in range(1, 5):
            for d in days:
                con.execute("INSERT INTO attendance(student_id,subject_id,date,status) VALUES(?,?,?,?)",
                            (sid, sub, d, "Present" if rnd.random() < 0.86 else "Absent"))
            con.execute("INSERT INTO marks(student_id,subject_id,exam_type,marks_obtained,max_marks) VALUES(?,?,?,?,?)",
                        (sid, sub, "Mid Term", rnd.randint(28, 49), 50))


# ----------------------------------------------------------------------------
# Security helpers: login, roles, CSRF
# ----------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") != "Administrator":
            flash("Only an Administrator can perform that action.", "error")
            return redirect(url_for("dashboard"))
        return view(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_forms():
    session.permanent = True
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf_token", "")):
            abort(400, "Invalid or missing form token. Please go back, refresh the page and try again.")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message=e.description), 400


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="The page you asked for was not found."), 404


@app.errorhandler(500)
def server_error(_e):
    return render_template("error.html", code=500, message="Something went wrong on the server."), 500


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def grade_for(pct):
    for limit, g_ in ((90, "A+"), (80, "A"), (70, "B+"), (60, "B"), (50, "C"), (40, "D")):
        if pct >= limit:
            return g_
    return "F"


def valid_date(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


def validate_student(form, student_id=None):
    """Return (clean_dict, error_list)."""
    errors = []
    roll = form.get("roll_no", "").strip().upper()
    name = " ".join(form.get("full_name", "").split())
    dob = form.get("dob", "").strip()
    email = form.get("email", "").strip()
    phone = form.get("phone", "").strip()
    course_id = form.get("course_id", "").strip()
    status = form.get("status", "Active")

    if not re.fullmatch(r"[A-Z0-9\-/]{3,20}", roll):
        errors.append("Roll number must be 3-20 characters (letters, digits, - or /).")
    if len(name) < 2 or len(name) > 80:
        errors.append("Full name must be between 2 and 80 characters.")
    if dob:
        d = valid_date(dob)
        if d is None or d >= date.today():
            errors.append("Date of birth must be a valid past date.")
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors.append("Email address is not valid.")
    if phone and not re.fullmatch(r"\d{10}", phone):
        errors.append("Phone number must be exactly 10 digits.")
    if not course_id.isdigit() or q("SELECT 1 FROM courses WHERE course_id=?", (course_id,), one=True) is None:
        errors.append("Please select a valid course.")
    if status not in STATUSES:
        errors.append("Invalid status.")
    if not errors:
        dup = q("SELECT student_id FROM students WHERE roll_no=? AND student_id IS NOT ?", (roll, student_id), one=True)
        if dup:
            errors.append("This roll number already exists.")
    clean = dict(roll_no=roll, full_name=name, dob=dob, email=email, phone=phone,
                 course_id=course_id, status=status)
    return clean, errors


# ----------------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------------
@app.route("/")
def home():
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        user = q("SELECT * FROM users WHERE username=?", (request.form.get("username", "").strip(),), one=True)
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user"], session["role"], session["user_id"] = user["username"], user["role"], user["user_id"]
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        user = q("SELECT * FROM users WHERE user_id=?", (session["user_id"],), one=True)
        old, new, again = (request.form.get(k, "") for k in ("old", "new", "again"))
        if not check_password_hash(user["password_hash"], old):
            flash("Current password is incorrect.", "error")
        elif len(new) < 8:
            flash("New password must be at least 8 characters.", "error")
        elif new != again:
            flash("New passwords do not match.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash=? WHERE user_id=?", (generate_password_hash(new), user["user_id"]))
            db.commit()
            flash("Password changed successfully.", "success")
            return redirect(url_for("dashboard"))
    return render_template("password.html", active="")


# ----------------------------------------------------------------------------
# Dashboard
# ----------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    count = lambda sql: q(sql, one=True)[0]
    avg = q("SELECT 100.0*SUM(status='Present')/COUNT(*) FROM attendance", one=True)[0] or 0
    recent = q("""SELECT s.student_id,s.roll_no,s.full_name,c.course_name,s.status FROM students s
                  JOIN courses c USING(course_id) ORDER BY s.student_id DESC LIMIT 5""")
    low = q("""SELECT s.student_id,s.roll_no,s.full_name,
                      ROUND(100.0*SUM(a.status='Present')/COUNT(*),1) AS pct
               FROM students s JOIN attendance a USING(student_id)
               WHERE s.status='Active' GROUP BY s.student_id HAVING pct < 75 ORDER BY pct LIMIT 5""")
    return render_template("dashboard.html", active="dash", avg=avg, recent=recent, low=low,
                           n_students=count("SELECT COUNT(*) FROM students WHERE status='Active'"),
                           n_courses=count("SELECT COUNT(*) FROM courses"),
                           n_subjects=count("SELECT COUNT(*) FROM subjects"))


# ----------------------------------------------------------------------------
# Students
# ----------------------------------------------------------------------------
def student_filter():
    text = request.args.get("q", "").strip()
    course = request.args.get("course", "")
    status = request.args.get("status", "")
    sql = """SELECT s.*, c.course_name FROM students s JOIN courses c USING(course_id)
             WHERE (s.full_name LIKE ? OR s.roll_no LIKE ?)"""
    args = [f"%{text}%", f"%{text}%"]
    if course.isdigit():
        sql += " AND s.course_id=?"
        args.append(course)
    if status in STATUSES:
        sql += " AND s.status=?"
        args.append(status)
    return q(sql + " ORDER BY s.roll_no", args), text, course, status


@app.route("/students")
@login_required
def students():
    rows, text, course, status = student_filter()
    return render_template("students.html", active="stu", rows=rows, text=text, course=course,
                           status=status, courses=q("SELECT * FROM courses"), statuses=STATUSES)


@app.route("/students/export")
@login_required
def export_students():
    rows, *_ = student_filter()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Roll No", "Name", "Course", "DOB", "Email", "Phone", "Status"])
    for r in rows:
        w.writerow([r["roll_no"], r["full_name"], r["course_name"], r["dob"], r["email"], r["phone"], r["status"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=students.csv"})


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    form, errors = {}, []
    if request.method == "POST":
        form, errors = validate_student(request.form)
        if not errors:
            db = get_db()
            db.execute("INSERT INTO students(roll_no,full_name,dob,email,phone,course_id,status) VALUES(?,?,?,?,?,?,?)",
                       (form["roll_no"], form["full_name"], form["dob"], form["email"], form["phone"],
                        form["course_id"], form["status"]))
            db.commit()
            flash(f"Student {form['full_name']} registered successfully.", "success")
            return redirect(url_for("students"))
    return render_template("student_form.html", active="add", form=form, errors=errors, editing=False,
                           courses=q("SELECT * FROM courses"), statuses=STATUSES)


@app.route("/students/<int:sid>/edit", methods=["GET", "POST"])
@admin_required
def edit_student(sid):
    student = q("SELECT * FROM students WHERE student_id=?", (sid,), one=True) or abort(404)
    form, errors = dict(student), []
    if request.method == "POST":
        form, errors = validate_student(request.form, sid)
        if not errors:
            db = get_db()
            db.execute("""UPDATE students SET roll_no=?,full_name=?,dob=?,email=?,phone=?,course_id=?,status=?
                          WHERE student_id=?""",
                       (form["roll_no"], form["full_name"], form["dob"], form["email"], form["phone"],
                        form["course_id"], form["status"], sid))
            db.commit()
            flash("Student record updated.", "success")
            return redirect(url_for("student_detail", sid=sid))
    return render_template("student_form.html", active="stu", form=form, errors=errors, editing=True,
                           courses=q("SELECT * FROM courses"), statuses=STATUSES)


@app.route("/students/<int:sid>/toggle", methods=["POST"])
@admin_required
def toggle_student(sid):
    """Records are deactivated, never deleted, so history is preserved."""
    s = q("SELECT * FROM students WHERE student_id=?", (sid,), one=True) or abort(404)
    new = "Inactive" if s["status"] == "Active" else "Active"
    db = get_db()
    db.execute("UPDATE students SET status=? WHERE student_id=?", (new, sid))
    db.commit()
    flash(f"{s['full_name']} is now {new}.", "success")
    return redirect(request.referrer or url_for("students"))


@app.route("/students/<int:sid>")
@login_required
def student_detail(sid):
    s = q("SELECT s.*,c.course_name FROM students s JOIN courses c USING(course_id) WHERE student_id=?", (sid,), one=True) or abort(404)
    att = q("""SELECT sub.subject_name, COUNT(*) AS total, SUM(a.status='Present') AS present,
                      ROUND(100.0*SUM(a.status='Present')/COUNT(*),1) AS pct
               FROM attendance a JOIN subjects sub USING(subject_id)
               WHERE a.student_id=? GROUP BY sub.subject_id""", (sid,))
    mk = q("""SELECT sub.subject_name, m.exam_type, m.marks_obtained, m.max_marks FROM marks m
              JOIN subjects sub USING(subject_id) WHERE m.student_id=? ORDER BY m.exam_type, sub.subject_name""", (sid,))
    return render_template("student_detail.html", active="stu", s=s, att=att, mk=mk)


# ----------------------------------------------------------------------------
# Courses and subjects
# ----------------------------------------------------------------------------
@app.route("/courses", methods=["GET", "POST"])
@login_required
def courses():
    if request.method == "POST":
        if session.get("role") != "Administrator":
            abort(400, "Only an Administrator can change courses.")
        db = get_db()
        try:
            if request.form.get("kind") == "course":
                name = " ".join(request.form.get("course_name", "").split())
                if len(name) < 2:
                    raise ValueError("Course name is required.")
                db.execute("INSERT INTO courses(course_name,duration) VALUES(?,?)", (name, request.form.get("duration", "").strip()))
                flash("Course added.", "success")
            else:
                name = " ".join(request.form.get("subject_name", "").split())
                cid = request.form.get("course_id", "")
                if len(name) < 2 or not cid.isdigit():
                    raise ValueError("Subject name and course are required.")
                db.execute("INSERT INTO subjects(subject_name,course_id) VALUES(?,?)", (name, cid))
                flash("Subject added.", "success")
            db.commit()
        except sqlite3.IntegrityError:
            flash("That course or subject already exists.", "error")
        except ValueError as e:
            flash(str(e), "error")
        return redirect(url_for("courses"))
    data = []
    for c in q("SELECT * FROM courses ORDER BY course_name"):
        data.append({"course": c,
                     "subjects": q("SELECT * FROM subjects WHERE course_id=? ORDER BY subject_name", (c["course_id"],)),
                     "count": q("SELECT COUNT(*) FROM students WHERE course_id=? AND status='Active'", (c["course_id"],), one=True)[0]})
    return render_template("courses.html", active="crs", data=data, courses=q("SELECT * FROM courses"))


# ----------------------------------------------------------------------------
# Attendance
# ----------------------------------------------------------------------------
def pick_subject():
    subjects = q("SELECT sub.*, c.course_name FROM subjects sub JOIN courses c USING(course_id) ORDER BY c.course_name, sub.subject_name")
    sid = request.values.get("subject", "")
    subject = next((s for s in subjects if str(s["subject_id"]) == sid), subjects[0] if subjects else None)
    return subjects, subject


@app.route("/attendance", methods=["GET", "POST"])
@login_required
def attendance():
    subjects, subject = pick_subject()
    if subject is None:
        flash("Please add a course and subject first.", "error")
        return redirect(url_for("courses"))
    day = valid_date(request.values.get("date", "")) or date.today()
    studs = q("SELECT * FROM students WHERE course_id=? AND status='Active' ORDER BY roll_no", (subject["course_id"],))
    if request.method == "POST" and request.form.get("save"):
        if day > date.today():
            flash("Attendance cannot be marked for a future date.", "error")
        else:
            db = get_db()
            for st in studs:
                status = "Present" if request.form.get(f"s{st['student_id']}") == "Present" else "Absent"
                db.execute("""INSERT INTO attendance(student_id,subject_id,date,status) VALUES(?,?,?,?)
                              ON CONFLICT(student_id,subject_id,date) DO UPDATE SET status=excluded.status""",
                           (st["student_id"], subject["subject_id"], day.isoformat(), status))
            db.commit()
            flash(f"Attendance saved for {len(studs)} students on {day.strftime('%d %b %Y')}.", "success")
        return redirect(url_for("attendance", subject=subject["subject_id"], date=day.isoformat()))
    existing = {r["student_id"]: r["status"] for r in
                q("SELECT student_id,status FROM attendance WHERE subject_id=? AND date=?", (subject["subject_id"], day.isoformat()))}
    return render_template("attendance.html", active="att", subjects=subjects, subject=subject, day=day,
                           studs=studs, existing=existing, today=date.today().isoformat())


@app.route("/attendance/report")
@login_required
def attendance_report():
    subjects, subject = pick_subject()
    if subject is None:
        return redirect(url_for("courses"))
    rows = q("""SELECT s.student_id,s.roll_no,s.full_name,COUNT(a.attendance_id) AS total,
                       COALESCE(SUM(a.status='Present'),0) AS present,
                       ROUND(100.0*SUM(a.status='Present')/NULLIF(COUNT(a.attendance_id),0),1) AS pct
                FROM students s LEFT JOIN attendance a ON a.student_id=s.student_id AND a.subject_id=?
                WHERE s.course_id=? AND s.status='Active' GROUP BY s.student_id ORDER BY s.roll_no""",
             (subject["subject_id"], subject["course_id"]))
    return render_template("attendance_report.html", active="att", subjects=subjects, subject=subject, rows=rows)


# ----------------------------------------------------------------------------
# Marks
# ----------------------------------------------------------------------------
@app.route("/marks", methods=["GET", "POST"])
@login_required
def marks():
    subjects, subject = pick_subject()
    if subject is None:
        flash("Please add a course and subject first.", "error")
        return redirect(url_for("courses"))
    exam = request.values.get("exam", EXAMS[0])
    exam = exam if exam in EXAMS else EXAMS[0]
    studs = q("SELECT * FROM students WHERE course_id=? AND status='Active' ORDER BY roll_no", (subject["course_id"],))
    max_marks = 50.0
    if request.method == "POST" and request.form.get("save"):
        try:
            max_marks = float(request.form.get("max_marks", "50"))
            if max_marks <= 0 or max_marks > 1000:
                raise ValueError
        except ValueError:
            flash("Maximum marks must be a positive number.", "error")
            return redirect(url_for("marks", subject=subject["subject_id"], exam=exam))
        db, saved, bad = get_db(), 0, []
        for st in studs:
            raw = request.form.get(f"m{st['student_id']}", "").strip()
            if raw == "":
                continue
            try:
                val = float(raw)
                if not 0 <= val <= max_marks:
                    raise ValueError
            except ValueError:
                bad.append(st["roll_no"])
                continue
            db.execute("""INSERT INTO marks(student_id,subject_id,exam_type,marks_obtained,max_marks) VALUES(?,?,?,?,?)
                          ON CONFLICT(student_id,subject_id,exam_type)
                          DO UPDATE SET marks_obtained=excluded.marks_obtained, max_marks=excluded.max_marks""",
                       (st["student_id"], subject["subject_id"], exam, val, max_marks))
            saved += 1
        db.commit()
        if saved:
            flash(f"Marks saved for {saved} student(s).", "success")
        if bad:
            flash(f"Not saved (must be a number from 0 to {max_marks:g}): {', '.join(bad)}", "error")
        return redirect(url_for("marks", subject=subject["subject_id"], exam=exam))
    cur = {r["student_id"]: r for r in
           q("SELECT * FROM marks WHERE subject_id=? AND exam_type=?", (subject["subject_id"], exam))}
    if cur:
        max_marks = next(iter(cur.values()))["max_marks"]
    return render_template("marks.html", active="mk", subjects=subjects, subject=subject, exam=exam, exams=EXAMS,
                           studs=studs, cur=cur, max_marks=max_marks)


# ----------------------------------------------------------------------------
# Result sheet
# ----------------------------------------------------------------------------
@app.route("/result/<int:sid>")
@login_required
def result(sid):
    s = q("SELECT s.*,c.course_name FROM students s JOIN courses c USING(course_id) WHERE student_id=?", (sid,), one=True) or abort(404)
    exam = request.args.get("exam", EXAMS[0])
    rows = q("""SELECT sub.subject_name, m.marks_obtained AS mo, m.max_marks AS mx,
                (SELECT ROUND(100.0*SUM(a.status='Present')/COUNT(*),1) FROM attendance a
                  WHERE a.student_id=m.student_id AND a.subject_id=m.subject_id) AS att
                FROM marks m JOIN subjects sub USING(subject_id)
                WHERE m.student_id=? AND m.exam_type=? ORDER BY sub.subject_name""", (sid, exam))
    total = sum(r["mo"] for r in rows)
    maximum = sum(r["mx"] for r in rows)
    pct = 100 * total / maximum if maximum else 0
    failed = any(r["mo"] < 0.4 * r["mx"] for r in rows)
    return render_template("result.html", active="res", s=s, rows=rows, exam=exam, exams=EXAMS, total=total,
                           maximum=maximum, pct=pct, grade=grade_for(pct), passed=bool(rows) and not failed)


@app.route("/result")
@login_required
def result_search():
    rows = q("SELECT s.student_id,s.roll_no,s.full_name,c.course_name FROM students s JOIN courses c USING(course_id) ORDER BY s.roll_no")
    return render_template("result_pick.html", active="res", rows=rows)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
