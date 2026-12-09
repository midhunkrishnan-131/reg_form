#!/usr/bin/env python3
"""Minimal Flask server for the multi-step registration form.

Run:  python3 app.py   ->  http://127.0.0.1:5000/
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from flask import Flask, render_template, request, url_for
from markupsafe import Markup

from validation import (
    LIMITS,
    VALID_PLANS,
    first_invalid,
    validate_registration,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # hard cap before we parse anything

# In a real app this comes from the environment, never from source.
SECRET = os.environ.get("FORM_SECRET", secrets.token_bytes(32))
if isinstance(SECRET, str):
    SECRET = SECRET.encode()

TOKEN_TTL_SECONDS = 60 * 60


# --------------------------------------------------------------------------
# Hidden field integrity
# --------------------------------------------------------------------------
# The form carries a hidden `plan` field. A hidden input is not hidden from
# the user in any meaningful sense - it is one click away in DevTools, and it
# is fully absent from the concept of "hidden" once you use curl. So it gets
# two independent defences:
#
#   1. It is signed. The signature covers the plan and the issue time, so a
#      tampered value fails verification.
#   2. Even when the signature verifies, the PRICE is looked up server-side
#      from VALID_PLANS. The client never gets to state a price at all. The
#      signature stops tampering; not trusting client-supplied money stops
#      the whole class of bug.
def sign_plan(plan: str, issued_at: int | None = None) -> tuple[str, str]:
    issued_at = issued_at or int(time.time())
    payload = f"{plan}|{issued_at}"
    sig = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return payload, sig


def verify_plan(payload: str, sig: str) -> tuple[str | None, str | None]:
    """Return (plan, error). Constant-time compare; no early exit on mismatch."""
    if not payload or not sig:
        return None, "Missing form integrity token. Please reload the page and try again."
    try:
        plan, issued_raw = payload.rsplit("|", 1)
        issued_at = int(issued_raw)
    except ValueError:
        return None, "Form integrity token is malformed. Please reload the page."

    expected = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None, "This form has been modified in transit and was rejected."
    if time.time() - issued_at > TOKEN_TTL_SECONDS:
        return None, "This form expired. Please reload the page and try again."
    if plan not in VALID_PLANS:
        return None, "Unknown plan."
    return plan, None


def render_form(errors=None, values=None, plan="pro", status=200, form_error=None):
    payload, sig = sign_plan(plan)
    errors = errors or {}
    html = render_template(
        "register.html",
        limits=LIMITS,
        errors=errors,
        values=values or {},
        focus_field=first_invalid(errors) if errors else None,
        plan_payload=payload,
        plan_sig=sig,
        plan=plan,
        form_error=form_error,
    )
    return html, status


@app.get("/")
def index():
    html, status = render_form()
    return html, status


@app.post("/register")
def register():
    plan, plan_error = verify_plan(
        request.form.get("plan_payload", ""), request.form.get("plan_sig", "")
    )
    cleaned, errors = validate_registration(request.form, request.files)

    if plan_error:
        # Tampering is not a field-level mistake; refuse the whole submission.
        app.logger.warning("Rejected submission: %s", plan_error)
        html, status = render_form(
            errors=errors, values=request.form, plan="pro", status=400,
            form_error=plan_error,
        )
        return html, status

    if errors:
        html, status = render_form(
            errors=errors, values=request.form, plan=plan, status=400
        )
        return html, status

    # Price is OURS, not theirs.
    price_cents = VALID_PLANS[plan]
    return render_template(
        "success.html",
        data=cleaned,
        plan=plan,
        price=f"{price_cents / 100:.2f}",
    )


# --------------------------------------------------------------------------
# XSS demonstration (attack #13)
# --------------------------------------------------------------------------
# /echo renders the submitted name through Jinja's autoescaping, which is on
# by default for .html templates. /echo-vulnerable deliberately bypasses it
# with Markup() so the difference can be shown side by side. The vulnerable
# route exists ONLY as a teaching artefact and is never linked from the form.
@app.post("/echo")
def echo_safe():
    return render_template("echo.html", name=request.form.get("full_name", ""))


@app.post("/echo-vulnerable")
def echo_vulnerable():
    raw = request.form.get("full_name", "")
    return render_template("echo.html", name=Markup(raw))  # DO NOT COPY


@app.errorhandler(413)
def too_large(_):
    return "Upload too large. Maximum 2 MB.", 413


if __name__ == "__main__":
    app.run(debug=False, port=int(os.environ.get("PORT", 5000)))
