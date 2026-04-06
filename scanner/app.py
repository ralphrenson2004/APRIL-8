from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_mysqldb import MySQL
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
import os
import secrets
import hashlib
import zipfile
import re
import json
import bcrypt
import subprocess
import tempfile
import shutil
from datetime import datetime

load_dotenv()

app = Flask(__name__)
CORS(app, origins="*", allow_headers=["Content-Type", "Authorization"], methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])

app.config['MYSQL_HOST']        = os.environ.get('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER']        = os.environ.get('MYSQL_USER', 'scanner')
app.config['MYSQL_PASSWORD']    = os.environ.get('MYSQL_PASSWORD', '')
app.config['MYSQL_DB']          = os.environ.get('MYSQL_DB', 'vuln_scanner')
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024

mysql = MySQL(app)

UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

SCANNER_CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'backend', 'scanner', 'scanner_cli.py')

DANGEROUS_PERMISSIONS = {
    'android.permission.READ_CONTACTS':            {'risk': 'HIGH',   'description': 'Can read your contacts'},
    'android.permission.WRITE_CONTACTS':           {'risk': 'HIGH',   'description': 'Can modify your contacts'},
    'android.permission.ACCESS_FINE_LOCATION':     {'risk': 'HIGH',   'description': 'Can track your exact location'},
    'android.permission.ACCESS_COARSE_LOCATION':   {'risk': 'MEDIUM', 'description': 'Can track approximate location'},
    'android.permission.RECORD_AUDIO':             {'risk': 'HIGH',   'description': 'Can record audio/microphone'},
    'android.permission.CAMERA':                   {'risk': 'HIGH',   'description': 'Can access camera'},
    'android.permission.READ_SMS':                 {'risk': 'HIGH',   'description': 'Can read SMS messages'},
    'android.permission.SEND_SMS':                 {'risk': 'HIGH',   'description': 'Can send SMS messages'},
    'android.permission.READ_CALL_LOG':            {'risk': 'HIGH',   'description': 'Can read call logs'},
    'android.permission.PROCESS_OUTGOING_CALLS':   {'risk': 'HIGH',   'description': 'Can intercept calls'},
    'android.permission.READ_EXTERNAL_STORAGE':    {'risk': 'MEDIUM', 'description': 'Can read files from storage'},
    'android.permission.WRITE_EXTERNAL_STORAGE':   {'risk': 'MEDIUM', 'description': 'Can write files to storage'},
    'android.permission.INTERNET':                 {'risk': 'LOW',    'description': 'Can access internet'},
    'android.permission.RECEIVE_BOOT_COMPLETED':   {'risk': 'MEDIUM', 'description': 'Starts automatically on boot'},
    'android.permission.REQUEST_INSTALL_PACKAGES': {'risk': 'HIGH',   'description': 'Can install other apps'},
    'android.permission.GET_ACCOUNTS':             {'risk': 'MEDIUM', 'description': 'Can access device accounts'},
}

def calculate_file_hash(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def extract_apk_info(filepath):
    info = {"package_name": "Unknown", "version": "Unknown", "files": []}
    try:
        with zipfile.ZipFile(filepath, "r") as apk:
            info["files"] = apk.namelist()
            info["has_manifest"] = "AndroidManifest.xml" in apk.namelist()
            info["has_dex"] = any(x.endswith(".dex") for x in apk.namelist())
    except Exception as e:
        info["error"] = str(e)
    return info

def analyze_permissions(filepath):
    found = []
    try:
        with zipfile.ZipFile(filepath, "r") as apk:
            if "AndroidManifest.xml" in apk.namelist():
                content = apk.read("AndroidManifest.xml").decode("utf-8", errors="ignore")
                for perm, details in DANGEROUS_PERMISSIONS.items():
                    if perm in content or perm.split(".")[-1] in content:
                        found.append({
                            "permission": perm,
                            "risk": details["risk"],
                            "description": details["description"],
                        })
    except:
        pass
    return found

def calculate_risk_score(vulnerabilities, permissions):
    score = 100
    severity_weights = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
    risk_weights     = {"HIGH": 8, "MEDIUM": 4, "LOW": 1}
    for v in vulnerabilities:
        score -= severity_weights.get(v.get("severity"), 0)
    for p in permissions:
        score -= risk_weights.get(p.get("risk"), 0)
    return max(0, score)

def score_to_level(risk_score):
    return (
        "CRITICAL" if risk_score < 30 else
        "HIGH"     if risk_score < 50 else
        "MEDIUM"   if risk_score < 70 else
        "LOW"
    )

def save_scan_to_db(user_id, filename, file_size, risk_score, risk_level, total_vulnerabilities, results_payload):
    cur = mysql.connection.cursor()
    cur.execute("""
        INSERT INTO scans (
            user_id, filename, file_size, status,
            risk_score, risk_level, total_vulnerabilities,
            results, created_at, updated_at
        )
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
    """, (
        user_id, filename, file_size, "completed",
        risk_score, risk_level, total_vulnerabilities,
        json.dumps(results_payload), datetime.now(), datetime.now()
    ))
    mysql.connection.commit()
    scan_id = cur.lastrowid
    cur.close()
    return scan_id

def iso(dt):
    return dt.isoformat() if isinstance(dt, datetime) else dt

# ── Auth helpers ───────────────────────────────────────────────────
def _token_to_user_id():
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1].strip()
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT user_id FROM user_tokens WHERE token=%s", (token,))
        row = cur.fetchone()
        cur.close()
        return row['user_id'] if row else None
    except:
        return None

def get_current_user():
    user_id = _token_to_user_id()
    if not user_id:
        return None
    cur = mysql.connection.cursor()
    cur.execute("SELECT id, name, email, role FROM users WHERE id=%s", (user_id,))
    user = cur.fetchone()
    cur.close()
    return user

def require_auth():
    user = get_current_user()
    if not user:
        return None, (jsonify({"error": "Unauthorized"}), 401)
    return user, None

def require_admin():
    user, err = require_auth()
    if err:
        return None, err
    if user.get("role") != "admin":
        return None, (jsonify({"error": "Forbidden"}), 403)
    return user, None

def _create_token(user_id):
    raw_token = secrets.token_hex(32)
    cur = mysql.connection.cursor()
    cur.execute(
        "INSERT INTO user_tokens (user_id, token, created_at) VALUES (%s, %s, NOW())",
        (user_id, raw_token)
    )
    mysql.connection.commit()
    cur.close()
    return raw_token

# ── Auth routes ────────────────────────────────────────────────────
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "Mobile Vulnerability Scanner"})

@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data     = request.get_json() or {}
    name     = data.get("name", "").strip()
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")
    if not name or not email or not password:
        return jsonify({"message": "Missing fields"}), 400
    cur = mysql.connection.cursor()
    cur.execute("SELECT id FROM users WHERE email=%s", (email,))
    if cur.fetchone():
        cur.close()
        return jsonify({"message": "Email already taken"}), 422
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    cur.execute("""
        INSERT INTO users (name, email, password, role, created_at, updated_at)
        VALUES (%s,%s,%s,'user',NOW(),NOW())
    """, (name, email, hashed))
    mysql.connection.commit()
    user_id = cur.lastrowid
    cur.close()
    token = _create_token(user_id)
    return jsonify({
        "token": token,
        "user": {"id": user_id, "name": name, "email": email, "role": "user"}
    }), 201

@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data     = request.get_json() or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE email=%s", (email,))
    user = cur.fetchone()
    cur.close()
    if not user:
        return jsonify({"message": "Invalid credentials"}), 401
    if not bcrypt.checkpw(password.encode("utf-8"), user["password"].encode("utf-8")):
        return jsonify({"message": "Invalid credentials"}), 401
    token = _create_token(user['id'])
    return jsonify({
        "token": token,
        "user": {"id": user["id"], "name": user["name"], "email": user["email"], "role": user["role"]}
    })

@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
        try:
            cur = mysql.connection.cursor()
            cur.execute("DELETE FROM user_tokens WHERE token=%s", (token,))
            mysql.connection.commit()
            cur.close()
        except:
            pass
    return jsonify({"message": "Logged out"})

@app.route("/api/auth/user", methods=["GET"])
def auth_user():
    user, err = require_auth()
    if err:
        return err
    return jsonify({"user": user})

# ── Scan routes ────────────────────────────────────────────────────
@app.route("/api/scan/upload", methods=["POST"])
def scan_upload():
    user, err = require_auth()
    if err:
        return err
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No file selected"}), 400
    if not file.filename.endswith((".apk", ".ipa")):
        return jsonify({"error": "Only APK and IPA files are supported"}), 400

    safe_original = secure_filename(file.filename)
    unique_name   = f"{user['id']}_{int(datetime.now().timestamp())}_{safe_original}"
    filepath      = os.path.join(UPLOAD_FOLDER, unique_name)

    try:
        file.save(filepath)
        file_hash = calculate_file_hash(filepath)
        file_size = os.path.getsize(filepath)
        apk_info  = extract_apk_info(filepath)
        perms     = analyze_permissions(filepath)

        # Use scanner_cli.py — same as Laravel flow
        cli_script = SCANNER_CLI
        if not os.path.isfile(cli_script):
            # fallback: look relative to this file
            cli_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'scanner_cli.py')

        result = subprocess.run(
            ['python3', cli_script, filepath],
            capture_output=True, text=True, timeout=600
        )
        vulns = []
        try:
            scan_json = json.loads(result.stdout)
            extracted = scan_json.get('extracted_text', [])
            # Basic pattern matching on extracted texts
            SIMPLE_PATTERNS = [
                (r'password\s*=\s*["\'][^"\']{4,}["\']',      'Hardcoded Password',     'CRITICAL'),
                (r'api_key\s*=\s*["\'][^"\']{8,}["\']',       'Hardcoded API Key',       'CRITICAL'),
                (r'AIza[0-9A-Za-z\-_]{35}',                   'Google API Key Exposed',  'CRITICAL'),
                (r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}', 'Firebase Key Exposed',    'CRITICAL'),
                (r'http://',                                   'Insecure HTTP',           'HIGH'),
                (r'setHostnameVerifier|ALLOW_ALL_HOSTNAME',    'SSL Verification Bypass', 'CRITICAL'),
                (r'trustAllCerts|X509TrustManager',            'SSL Cert Bypass',         'CRITICAL'),
                (r'MD5|SHA1(?![\d])',                          'Weak Hash Algorithm',     'HIGH'),
                (r'new Random\(\)',                            'Insecure Random',         'MEDIUM'),
                (r'Log\.[dviwef]\(',                           'Debug Logging',           'LOW'),
            ]
            seen = set()
            for block in extracted:
                source  = block.get('source', '')
                content = block.get('content', '')
                for pattern, name, severity in SIMPLE_PATTERNS:
                    key = f"{name}|{source}"
                    if key in seen:
                        continue
                    if re.search(pattern, content, re.IGNORECASE):
                        seen.add(key)
                        vulns.append({
                            "name":        name,
                            "title":       name,
                            "severity":    severity,
                            "file":        source,
                            "file_path":   source,
                            "description": f"Found in {source}",
                            "count":       1,
                        })
        except Exception as e:
            pass

        risk_score = calculate_risk_score(vulns, perms)
        risk_level = score_to_level(risk_score)

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in vulns:
            sev = v.get("severity")
            if sev in severity_counts:
                severity_counts[sev] += 1

        results_payload = {
            "file_info": {
                "name": safe_original, "size": file_size,
                "hash_sha256": file_hash,
                "package_name": apk_info.get("package_name", "Unknown"),
                "version": apk_info.get("version", "Unknown"),
                "total_files": len(apk_info.get("files", [])),
            },
            "severity_counts": severity_counts,
            "vulnerabilities": vulns,
            "permissions": perms,
        }
        scan_id = save_scan_to_db(
            user_id=user["id"], filename=safe_original, file_size=file_size,
            risk_score=risk_score, risk_level=risk_level,
            total_vulnerabilities=len(vulns), results_payload=results_payload
        )
        return jsonify({
            "status": "completed", "scan_id": scan_id,
            "timestamp": datetime.now().isoformat(),
            "file_info": results_payload["file_info"],
            "risk_score": risk_score, "risk_level": risk_level,
            "summary": {
                "total_vulnerabilities": len(vulns),
                "severity_counts": severity_counts,
                "total_dangerous_permissions": len(perms),
            },
            "vulnerabilities": vulns,
            "permissions": perms,
        })
    finally:
        try:
            if os.path.exists(filepath):
                os.remove(filepath)
        except:
            pass

@app.route("/api/scan/my", methods=["GET"])
def scan_my():
    user, err = require_auth()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT id, filename AS app_name, risk_score, risk_level,
               status, total_vulnerabilities AS vulnerabilities_count,
               created_at
        FROM scans
        WHERE user_id=%s
        ORDER BY created_at DESC
        LIMIT 50
    """, (user["id"],))
    rows = cur.fetchall()
    cur.close()
    for r in rows:
        r["created_at"] = iso(r.get("created_at"))
    return jsonify({"data": rows})

@app.route("/api/scan/<int:scan_id>", methods=["GET"])
def get_scan(scan_id):
    user, err = require_auth()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM scans WHERE id=%s", (scan_id,))
    row = cur.fetchone()
    cur.close()
    if not row:
        return jsonify({"error": "Scan not found"}), 404
    if row.get("user_id") != user["id"] and user.get("role") != "admin":
        return jsonify({"error": "Forbidden"}), 403
    row["created_at"] = iso(row.get("created_at"))
    row["updated_at"] = iso(row.get("updated_at"))
    if row.get("results"):
        try:
            row["results"] = json.loads(row["results"])
        except:
            pass
    return jsonify(row)

@app.route("/api/scan/history", methods=["GET"])
def scan_history():
    return scan_my()

# ── Admin routes ───────────────────────────────────────────────────
@app.route("/api/admin/stats", methods=["GET"])
def admin_stats():
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT
            COUNT(*) AS total_scans,
            COUNT(DISTINCT filename) AS apps_scanned,
            SUM(CASE WHEN risk_level='CRITICAL' THEN total_vulnerabilities ELSE 0 END) AS critical_vulns,
            SUM(CASE WHEN risk_level='HIGH'     THEN total_vulnerabilities ELSE 0 END) AS high_vulns,
            SUM(CASE WHEN risk_level='MEDIUM'   THEN total_vulnerabilities ELSE 0 END) AS medium_vulns,
            SUM(CASE WHEN risk_level='LOW'      THEN total_vulnerabilities ELSE 0 END) AS low_vulns
        FROM scans
    """)
    row = cur.fetchone()
    cur.close()
    return jsonify({
        "total_scans":    int(row["total_scans"]    or 0),
        "apps_scanned":   int(row["apps_scanned"]   or 0),
        "critical_vulns": int(row["critical_vulns"] or 0),
        "high_vulns":     int(row["high_vulns"]     or 0),
        "medium_vulns":   int(row["medium_vulns"]   or 0),
        "low_vulns":      int(row["low_vulns"]      or 0),
    })

@app.route("/api/admin/scans", methods=["GET"])
def admin_all_scans():
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT s.id, s.filename AS app_name, s.risk_score, s.risk_level,
               s.status, s.total_vulnerabilities AS vulnerabilities_count,
               s.created_at, u.name AS user_name, u.email AS user_email
        FROM scans s
        LEFT JOIN users u ON s.user_id = u.id
        ORDER BY s.created_at DESC
        LIMIT 100
    """)
    rows = cur.fetchall()
    cur.close()
    for r in rows:
        r["created_at"] = iso(r.get("created_at"))
    return jsonify({"data": rows})

@app.route("/api/admin/scans/<int:scan_id>", methods=["GET"])
def admin_scan_detail(scan_id):
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM scans WHERE id=%s", (scan_id,))
    row = cur.fetchone()
    cur.close()
    if not row:
        return jsonify({"error": "Scan not found"}), 404
    row["created_at"] = iso(row.get("created_at"))
    row["updated_at"] = iso(row.get("updated_at"))
    if row.get("results"):
        try:
            row["results"] = json.loads(row["results"])
        except:
            pass
    return jsonify(row)

@app.route("/api/admin/scans/<int:scan_id>", methods=["DELETE"])
def admin_delete_scan(scan_id):
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("DELETE FROM scans WHERE id=%s", (scan_id,))
    mysql.connection.commit()
    cur.close()
    return jsonify({"message": "Scan deleted"})

@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC")
    users = cur.fetchall()
    cur.close()
    for u in users:
        u["created_at"] = iso(u.get("created_at"))
    return jsonify({"data": users})

@app.route("/api/admin/users/<int:user_id>/scans", methods=["GET"])
def admin_user_scans(user_id):
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT id, filename AS app_name, risk_score, risk_level,
               status, total_vulnerabilities AS vulnerabilities_count,
               created_at
        FROM scans WHERE user_id=%s ORDER BY created_at DESC
    """, (user_id,))
    scans = cur.fetchall()
    cur.close()
    for s in scans:
        s["created_at"] = iso(s.get("created_at"))
    return jsonify({"data": scans})

@app.route("/api/admin/users/<int:user_id>", methods=["DELETE"])
def admin_delete_user(user_id):
    _, err = require_admin()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("DELETE FROM scans WHERE user_id=%s", (user_id,))
    cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
    mysql.connection.commit()
    cur.close()
    return jsonify({"message": "User deleted"})

# ── Notifications ──────────────────────────────────────────────────
@app.route("/api/notifications", methods=["GET"])
def get_notifications():
    user, err = require_auth()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT id, message, type, is_read, created_at
        FROM notifications
        WHERE user_id=%s
        ORDER BY created_at DESC
        LIMIT 50
    """, (user['id'],))
    rows = cur.fetchall()
    cur.close()
    for r in rows:
        r['created_at'] = iso(r.get('created_at'))
    return jsonify({"data": rows})

@app.route("/api/notifications", methods=["POST"])
def post_notification():
    user, err = require_auth()
    if err:
        return err
    data = request.get_json() or {}
    cur = mysql.connection.cursor()
    cur.execute("""
        INSERT INTO notifications (user_id, message, type, created_at)
        VALUES (%s, %s, %s, NOW())
    """, (user['id'], data.get("message", ""), data.get("type", "info")))
    mysql.connection.commit()
    notif_id = cur.lastrowid
    cur.close()
    return jsonify({"id": notif_id, "message": "Notification created"}), 201

@app.route("/api/notifications", methods=["DELETE"])
def clear_notifications():
    user, err = require_auth()
    if err:
        return err
    cur = mysql.connection.cursor()
    cur.execute("DELETE FROM notifications WHERE user_id=%s", (user['id'],))
    mysql.connection.commit()
    cur.close()
    return jsonify({"message": "Cleared"})

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
