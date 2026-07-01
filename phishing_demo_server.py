import time

from flask import Flask, redirect, render_template_string

app = Flask(__name__)

BASE = "http://localhost:8000"
TEST_URLS = {
    "SAFE URL": f"{BASE}/safe-page",
    "PHISHING STYLE URL": f"{BASE}/account-security-verification-login-update",
    "MULTI REDIRECT TEST": f"{BASE}/login",
    "LONG SUSPICIOUS URL": f"{BASE}/account-security-verification-update-paypal-login-user-session-id-98472-confirmation-check",
    "REDIRECT LOOP TEST": f"{BASE}/loop-start",
}


def _print_banner():
    print("-" * 50)
    print("DEMO TEST URLS (Copy and paste into chat)")
    print("-" * 50)
    print()
    for label, url in TEST_URLS.items():
        print(label)
        print(url)
        print()
    print("[Demo Tip] Paste these URLs into the messaging app to trigger the detection pipeline.")
    print("-" * 50)


def _delay(seconds=1.2):
    time.sleep(seconds)


def _page(title, subtitle, body, accent="#b42318"):
    return render_template_string(
        """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>{{ title }}</title>
          <style>
            body { font-family: Arial, sans-serif; margin: 0; background: linear-gradient(135deg, #f7f4ef, #ebe1d2); color: #1f2937; }
            .wrap { max-width: 780px; margin: 48px auto; background: white; border-radius: 18px; padding: 32px; box-shadow: 0 20px 60px rgba(0,0,0,.12); }
            .badge { display: inline-block; padding: 6px 12px; border-radius: 999px; background: {{ accent }}; color: white; font-size: 12px; letter-spacing: .08em; text-transform: uppercase; }
            h1 { margin: 18px 0 10px; font-size: 34px; }
            p { line-height: 1.7; }
            .card { margin-top: 24px; padding: 20px; border-radius: 14px; background: #f8fafc; border: 1px solid #e5e7eb; }
            input { width: 100%; padding: 12px 14px; margin: 10px 0; border: 1px solid #d1d5db; border-radius: 10px; }
            button { border: 0; padding: 12px 18px; border-radius: 10px; background: {{ accent }}; color: white; font-weight: 700; cursor: pointer; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <span class="badge">{{ subtitle }}</span>
            <h1>{{ title }}</h1>
            <div class="card">{{ body|safe }}</div>
          </div>
        </body>
        </html>
        """,
        title=title,
        subtitle=subtitle,
        body=body,
        accent=accent,
    )


@app.route("/safe-page")
def safe_page():
    return _page(
        "Community Guidelines",
        "Safe Demo",
        "<p>This is a normal local page used to demonstrate a benign URL flow.</p>"
        "<p>No redirects, no credential prompts, and no suspicious URL structure are present here.</p>",
        accent="#0f766e",
    )


@app.route("/login")
def login_redirect():
    _delay()
    return redirect("/redirect1", code=302)


@app.route("/redirect1")
def redirect1():
    _delay(1.0)
    return redirect("/redirect2", code=302)


@app.route("/redirect2")
def redirect2():
    _delay(1.3)
    return redirect("/redirect3", code=302)


@app.route("/redirect3")
def redirect3():
    _delay(1.1)
    return redirect("/fake-login", code=302)


@app.route("/account-security-verification-login-update")
def phishing_style():
    return _page(
        "Account Security Verification",
        "Phishing-Style Demo",
        "<p>Your account session has expired. Verify your login status to prevent access limits.</p>"
        "<p>This route is intentionally named to look suspicious for the detection demo.</p>",
    )


@app.route("/account-security-verification-update-paypal-login-user-session-id-98472-confirmation-check")
def long_suspicious():
    return _page(
        "Payment Session Confirmation",
        "Long Suspicious Demo",
        "<p>This intentionally long path contains several phishing keywords to trigger static URL risk indicators.</p>",
    )


@app.route("/loop-start")
def loop_start():
    _delay()
    return redirect("/loop-middle", code=302)


@app.route("/loop-middle")
def loop_middle():
    _delay()
    return redirect("/loop-start", code=302)


@app.route("/fake-login")
def fake_login():
    return _page(
        "Secure Account Login",
        "Fake Login Demo",
        """
        <p>This page simulates a phishing landing page for the behavioral sandbox.</p>
        <form>
          <label>Email</label>
          <input type="email" placeholder="name@example.com">
          <label>Password</label>
          <input type="password" placeholder="Enter your password">
          <button type="submit">Continue</button>
        </form>
        """,
    )


if __name__ == "__main__":
    _print_banner()
    app.run(host="127.0.0.1", port=8000, debug=False)
