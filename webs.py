#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ngrok-ssh-dashboard (single file)
==================================
- تونل ngrok TCP برای SSH باز می‌کند و آدرس عمومی را در ترمینال چاپ می‌کند
- پنل وب پسورددار (mxyou / 9) با اطلاعات زنده سیستم
- در اولین اجرا، اگر توکن ngrok نبود، از کاربر می‌پرسد و ذخیره می‌کند
- برای اجرا در پس‌زمینه (systemd) آماده است

پیش‌نیازها:
    pip install pyngrok psutil flask scapy

اولین اجرا (دستی، برای وارد کردن توکن):
    python3 ngrok_dashboard.py

اجراهای بعدی (خودکار / systemd):
    sudo systemctl start ngrok-dashboard
"""

import os
import sys
import time
import socket
import threading
import ipaddress
from datetime import datetime, timedelta
from functools import wraps

import psutil
from flask import Flask, Response, request, render_template_string
from pyngrok import ngrok

# ============================================================
#  تنظیمات
# ============================================================
SCRIPT_DIR     = os.path.dirname(os.path.abspath(__file__))
TOKEN_FILE     = os.path.join(SCRIPT_DIR, ".ngrok_dashboard_token")

SSH_LOCAL_PORT = 22
DASHBOARD_PORT = 5000
DASHBOARD_USER = "mxyou"
DASHBOARD_PASS = "9"

# ============================================================
#  مدیریت توکن ngrok (سوال در اولین اجرا)
# ============================================================

def _save_token(token: str) -> None:
    """ذخیره توکن با مجوز محدود."""
    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        f.write(token.strip())
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass


def _load_saved_token() -> str:
    """خواندن توکن ذخیره‌شده (در صورت وجود)."""
    if not os.path.isfile(TOKEN_FILE):
        return ""
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def load_or_ask_token() -> str:
    """
    توکن را به ترتیب اولویت از این منابع می‌گیرد:
      1) متغیر محیطی NGROK_AUTHTOKEN
      2) فایل ذخیره‌شده کنار اسکریپت
      3) پرسش تعاملی از کاربر (فقط اگر ترمینال در دسترس باشد)

    در مورد ۳، توکن ذخیره می‌شود تا اجراهای بعدی سوال نپرسند.
    """
    # 1) متغیر محیطی
    env_token = os.environ.get("NGROK_AUTHTOKEN", "").strip()
    if env_token and env_token != "YOUR_NGROK_AUTHTOKEN":
        print(f"[✓] توکن ngrok از متغیر محیطی NGROK_AUTHTOKEN خوانده شد.")
        return env_token

    # 2) فایل ذخیره‌شده
    saved = _load_saved_token()
    if saved:
        print(f"[✓] توکن ngrok از فایل {TOKEN_FILE} بارگذاری شد.")
        return saved

    # 3) پرسش از کاربر
    if not sys.stdin.isatty():
        print("=" * 60)
        print("  ❌ توکن ngrok پیدا نشد و امکان پرسش تعاملی هم نیست.")
        print("=" * 60)
        print("  لطفاً یکی از این دو کار را انجام دهید:")
        print(f"   الف) یک بار اسکریپت را دستی اجرا کنید تا توکن را بپرسد و در")
        print(f"        {TOKEN_FILE} ذخیره کند.")
        print("   ب) توکن را در متغیر محیطی NGROK_AUTHTOKEN قرار دهید.")
        sys.exit(1)

    print("=" * 60)
    print("  🔑 توکن ngrok هنوز تنظیم نشده است")
    print("=" * 60)
    print("  برای دریافت توکن، به این آدرس بروید:")
    print("  https://dashboard.ngrok.com/get-started/your-authtoken")
    print()
    token = input("  Authtoken خود را وارد کنید: ").strip()

    if not token:
        print("[!] توکن خالی است. خروج.")
        sys.exit(1)

    _save_token(token)
    print(f"[✓] توکن ذخیره شد در: {TOKEN_FILE}")
    print("[✓] از اجراهای بعدی، دیگر پرسیده نمی‌شود.")
    print()
    return token


# ============================================================
#  متغیرهای سراسری شبکه
# ============================================================
_net_lock = threading.Lock()
_net_prev = {
    "time": time.time(),
    "sent": psutil.net_io_counters().bytes_sent,
    "recv": psutil.net_io_counters().bytes_recv,
}
_net_speed = {"up": 0.0, "down": 0.0}


# ============================================================
#  توابع کمکی
# ============================================================

def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_boot_info() -> dict:
    boot_dt = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot_dt
    return {
        "boot_time": boot_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "uptime": str(timedelta(seconds=int(uptime.total_seconds()))),
    }


def get_running_processes(limit: int = 20) -> list:
    procs = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
        try:
            info = p.info
            procs.append({
                "pid":  info["pid"],
                "name": info["name"] or "?",
                "user": info["username"] or "?",
                "cpu":  round(info["cpu_percent"] or 0, 1),
                "mem":  round(info["memory_percent"] or 0, 1),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: x["cpu"], reverse=True)
    return procs[:limit]


def get_connected_devices() -> list:
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        return [{"ip": "scapy نصب نیست", "mac": ""}]

    local_ip = get_local_ip()
    subnet = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
    try:
        arp_req = ARP(pdst=subnet)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        answered, _ = srp(broadcast / arp_req, timeout=3, verbose=0)
        return [{"ip": r.psrc, "mac": r.hwsrc} for _, r in answered]
    except Exception as e:
        return [{"ip": f"خطا: {e}", "mac": ""}]


def _net_speed_worker(interval: float = 1.0):
    global _net_speed, _net_prev
    while True:
        time.sleep(interval)
        with _net_lock:
            now = time.time()
            cur = psutil.net_io_counters()
            dt = max(now - _net_prev["time"], 0.001)
            up   = (cur.bytes_sent - _net_prev["sent"]) * 8 / dt / (1024 * 1024)
            down = (cur.bytes_recv - _net_prev["recv"]) * 8 / dt / (1024 * 1024)
            _net_speed = {"up": round(up, 2), "down": round(down, 2)}
            _net_prev = {"time": now, "sent": cur.bytes_sent, "recv": cur.bytes_recv}


# ============================================================
#  Flask Dashboard
# ============================================================
app = Flask(__name__)
app.secret_key = "change-me-to-a-random-secret-key"


def check_auth(u, p):
    return u == DASHBOARD_USER and p == DASHBOARD_PASS


def authenticate():
    return Response(
        "برای دسترسی، نام کاربری و رمز عبور را وارد کنید.",
        401,
        {"WWW-Authenticate": 'Basic realm="Dashboard"'},
    )


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return authenticate()
        return f(*args, **kwargs)
    return decorated


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="UTF-8">
  <title>پنل مانیتورینگ سیستم</title>
  <meta http-equiv="refresh" content="5">
  <style>
    body { font-family: Tahoma, sans-serif; background: #0f172a; color: #e2e8f0; padding: 20px; }
    h1 { color: #38bdf8; }
    .card { background: #1e293b; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { padding: 8px 10px; text-align: right; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; }
    .speed-up { color: #f87171; } .speed-down { color: #4ade80; }
  </style>
</head>
<body>
  <h1>🖥️ پنل مانیتورینگ زنده</h1>

  <div class="grid">
    <div class="card">
      <h3>⏱️ زمان روشن شدن سیستم</h3>
      <p>زمان Boot: <b>{{ boot.boot_time }}</b></p>
      <p>مدت Uptime: <b>{{ boot.uptime }}</b></p>
    </div>
    <div class="card">
      <h3>🌐 سرعت لحظه‌ای اینترنت</h3>
      <p>⬆️ آپلود: <span class="speed-up">{{ speed.up }} Mbps</span></p>
      <p>⬇️ دانلود: <span class="speed-down">{{ speed.down }} Mbps</span></p>
    </div>
  </div>

  <div class="card">
    <h3>📡 دستگاه‌های متصل به شبکه محلی (ARP)</h3>
    {% if devices %}
    <table>
      <tr><th>IP</th><th>MAC</th></tr>
      {% for d in devices %}
      <tr><td>{{ d.ip }}</td><td>{{ d.mac }}</td></tr>
      {% endfor %}
    </table>
    {% else %}<p>هیچ دستگاهی پیدا نشد.</p>{% endif %}
  </div>

  <div class="card">
    <h3>⚙️ برنامه‌های در حال اجرا (بر اساس CPU)</h3>
    <table>
      <tr><th>PID</th><th>نام</th><th>کاربر</th><th>CPU%</th><th>RAM%</th></tr>
      {% for p in processes %}
      <tr><td>{{ p.pid }}</td><td>{{ p.name }}</td><td>{{ p.user }}</td>
          <td>{{ p.cpu }}</td><td>{{ p.mem }}</td></tr>
      {% endfor %}
    </table>
  </div>
</body>
</html>
"""


@app.route("/")
@requires_auth
def dashboard():
    with _net_lock:
        speed = dict(_net_speed)
    return render_template_string(
        HTML_TEMPLATE,
        boot=get_boot_info(),
        speed=speed,
        devices=get_connected_devices(),
        processes=get_running_processes(),
    )


# ============================================================
#  Main
# ============================================================

def main():
    # ---- 1) توکن ngrok: بارگذاری یا پرسش ----
    token = load_or_ask_token()
    ngrok.set_auth_token(token)

    local_ip = get_local_ip()

    print("=" * 60)
    print("  🚀 ngrok-ssh-dashboard در حال اجرا")
    print("=" * 60)
    print(f"  IP محلی دستگاه         : {local_ip}")
    print(f"  پورت SSH محلی         : {SSH_LOCAL_PORT}")
    print("-" * 60)

    # ---- 2) باز کردن تونل ----
    try:
        tunnel = ngrok.connect(SSH_LOCAL_PORT, "tcp")
        public_url = tunnel.public_url
    except Exception as e:
        print(f"[!] خطا در باز کردن تونل ngrok: {e}")
        sys.exit(1)

    addr = public_url.replace("tcp://", "")
    host, port = addr.rsplit(":", 1)

    print(f"  🌍 آدرس عمومی SSH (ngrok): {public_url}")
    print(f"      Host : {host}")
    print(f"      Port : {port}")
    print("-" * 60)
    print(f"  📊 پنل وب              : http://127.0.0.1:{DASHBOARD_PORT}")
    print(f"  🔐 نام کاربری          : {DASHBOARD_USER}")
    print(f"  🔑 رمز عبور            : {DASHBOARD_PASS}")
    print("=" * 60)
    print(f"  دستور اتصال SSH از بیرون:")
    print(f"    ssh -p {port} {os.getenv('USER', 'user')}@{host}")
    print("=" * 60)

    # ---- 3) ترد محاسبه سرعت ----
    threading.Thread(target=_net_speed_worker, daemon=True).start()

    # ---- 4) اجرای Flask ----
    app.run(host="127.0.0.1", port=DASHBOARD_PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()