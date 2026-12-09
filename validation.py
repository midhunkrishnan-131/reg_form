"""Server-side validation for the registration form.

WHY THESE RULES ARE DELIBERATELY DUPLICATED FROM THE CLIENT
===========================================================
Every rule in this module also exists as an HTML attribute in
templates/register.html. That is not an oversight and it is not a DRY
violation to be refactored away. The two copies do different jobs:

  * The HTML attributes are a USER EXPERIENCE feature. They give instant,
    in-place feedback so nobody fills in eleven fields and then learns on
    submit that the phone number was wrong. They are a convenience.

  * This module is the SECURITY AND INTEGRITY boundary. It is the only
    copy that is actually enforced.

The client copy cannot be trusted, because it does not run on our computer.
An attacker controls the entire client: they can delete `required` in
DevTools, raise `maxlength`, disable JavaScript, replay the request with
curl, or write a script that never loads the page at all. None of those are
exotic; each is demonstrated in ATTACK_LOG.md. The browser is a rendering
hint, not an enforcement mechanism. An HTTP request is just bytes on a
socket, and the server has no way to know whether a well-formed POST came
from our form, someone else's form, or a shell loop.

The rules must therefore be restated here in a language the attacker does
not control. The duplication IS the design: one copy for people who are
filling the form honestly, one copy for everyone else.

Two practical consequences:
  1. The server copy must be at least as strict as the client copy. If they
     drift, the server wins and the client is the bug.
  2. When a rule changes, both copies change. The constants below are the
     single source of truth for those numbers, and register.html reads them
     from the same dict, so the numbers cannot drift even though the
     enforcement is deliberately implemented twice.
"""

from __future__ import annotations

import re

# Single source of truth for the numeric limits. app.py passes this into the
# template so the HTML attributes and the checks below cannot disagree.
LIMITS = {
    "full_name_min": 2,
    "full_name_max": 70,
    "username_min": 3,
    "username_max": 20,
    "password_min": 12,
    "password_max": 128,
    "age_min": 18,
    "age_max": 120,
    "bio_max": 300,
    "upload_max_bytes": 2 * 1024 * 1024,  # 2 MB, also stated in the UI
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
# Deliberately permissive: E.164-ish, allows +, spaces, hyphens, parentheses.
PHONE_RE = re.compile(r"^\+?[0-9\s\-()]{7,20}$")
# Pragmatic email check. Real confirmation is the verification email, not a regex.
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+\.[^@\s]{2,}$")
POSTCODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\s\-]{2,11}$")

VALID_PLANS = {"free": 0, "pro": 1200, "team": 4900}  # price in cents, server-owned
VALID_CONTACT = {"email", "sms", "none"}
VALID_INTERESTS = {"security", "frontend", "backend", "devops", "design"}
ALLOWED_UPLOAD_EXT = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_UPLOAD_MIME = {"image/png", "image/jpeg", "image/webp"}


def _s(form, key: str) -> str:
    """Fetch a field as a stripped string. Missing field -> empty string.

    Note the default: a field the attacker simply deleted from the POST body
    must behave exactly like a field they left blank, never like a pass.
    """
    return (form.get(key) or "").strip()


def validate_registration(form, files=None) -> tuple[dict, dict]:
    """Return (cleaned, errors). Empty errors dict means the submission is valid.

    Mirrors the HTML constraints in register.html, on purpose. See module docstring.
    """
    errors: dict[str, str] = {}
    cleaned: dict[str, object] = {}

    # --- Step 1: identity -------------------------------------------------
    full_name = _s(form, "full_name")
    if not full_name:
        errors["full_name"] = "Enter your full name."
    elif len(full_name) < LIMITS["full_name_min"]:
        errors["full_name"] = f"Full name must be at least {LIMITS['full_name_min']} characters."
    elif len(full_name) > LIMITS["full_name_max"]:
        # Mirrors maxlength, which the browser enforces only as a typing limit.
        errors["full_name"] = f"Full name must be {LIMITS['full_name_max']} characters or fewer."
    cleaned["full_name"] = full_name

    username = _s(form, "username")
    if not username:
        errors["username"] = "Choose a username."
    elif not USERNAME_RE.fullmatch(username):
        errors["username"] = (
            f"Username must be {LIMITS['username_min']}-{LIMITS['username_max']} characters, "
            "letters, numbers and underscores only."
        )
    cleaned["username"] = username

    email = _s(form, "email")
    if not email:
        errors["email"] = "Enter your email address."
    elif len(email) > 254 or not EMAIL_RE.fullmatch(email):
        errors["email"] = "Enter an email address in the format name@example.com."
    cleaned["email"] = email

    # type="tel" is free-form by design, so the regex is the real constraint.
    phone = _s(form, "phone")
    if not phone:
        errors["phone"] = "Enter a phone number."
    elif not PHONE_RE.fullmatch(phone):
        errors["phone"] = (
            "Enter a phone number using digits, spaces, hyphens or brackets, "
            "optionally starting with +."
        )
    elif len(re.sub(r"\D", "", phone)) < 7:
        errors["phone"] = "That phone number has too few digits."
    cleaned["phone"] = phone

    # --- Step 2: account --------------------------------------------------
    password = form.get("password") or ""  # never strip a password
    confirm = form.get("password_confirm") or ""
    if not password:
        errors["password"] = "Choose a password."
    elif len(password) < LIMITS["password_min"]:
        errors["password"] = f"Password must be at least {LIMITS['password_min']} characters."
    elif len(password) > LIMITS["password_max"]:
        # Upper bound matters: unbounded input into a slow KDF is a DoS vector.
        errors["password"] = f"Password must be {LIMITS['password_max']} characters or fewer."
    elif password != confirm:
        errors["password_confirm"] = "The two passwords do not match."
    cleaned["password_set"] = bool(password and "password" not in errors)

    age_raw = _s(form, "age")
    if not age_raw:
        errors["age"] = "Enter your age."
    else:
        try:
            age = int(age_raw)
        except ValueError:
            # min/max are meaningless if the value is not a number at all.
            errors["age"] = "Age must be a whole number."
        else:
            if age < LIMITS["age_min"]:
                errors["age"] = f"You must be at least {LIMITS['age_min']} to register."
            elif age > LIMITS["age_max"]:
                errors["age"] = f"Enter an age of {LIMITS['age_max']} or below."
            else:
                cleaned["age"] = age

    postcode = _s(form, "postcode")
    if not postcode:
        errors["postcode"] = "Enter your postcode."
    elif not POSTCODE_RE.fullmatch(postcode):
        errors["postcode"] = "Enter a valid postcode."
    cleaned["postcode"] = postcode

    # --- Step 3: preferences ---------------------------------------------
    # Radio group. A radio group with nothing selected submits NO key at all,
    # so "missing" and "invalid" are the same failure here.
    contact = _s(form, "contact_pref")
    if contact not in VALID_CONTACT:
        errors["contact_pref"] = "Choose how you would like to be contacted."
    cleaned["contact_pref"] = contact

    # Checkbox group. Allow-list membership, not just "is it a string".
    interests = [i.strip() for i in form.getlist("interests")]
    unknown = [i for i in interests if i not in VALID_INTERESTS]
    if not interests:
        errors["interests"] = "Choose at least one interest."
    elif unknown:
        errors["interests"] = "One or more selected interests are not valid options."
    elif len(interests) > len(VALID_INTERESTS):
        errors["interests"] = "Too many interests submitted."
    cleaned["interests"] = [i for i in interests if i in VALID_INTERESTS]

    bio = _s(form, "bio")
    if len(bio) > LIMITS["bio_max"]:
        errors["bio"] = f"Keep your bio to {LIMITS['bio_max']} characters or fewer."
    cleaned["bio"] = bio

    if _s(form, "terms") != "accepted":
        errors["terms"] = "You must accept the terms to create an account."
    cleaned["terms"] = True

    # --- File upload ------------------------------------------------------
    # The accept="" attribute is a file-picker filter, nothing more. The user
    # can pick "All files", and a curl request has no picker at all.
    upload = (files or {}).get("avatar")
    if upload and upload.filename:
        name = upload.filename.lower()
        ext = name[name.rfind("."):] if "." in name else ""
        if ext not in ALLOWED_UPLOAD_EXT:
            errors["avatar"] = "Avatar must be a PNG, JPEG or WebP image."
        elif upload.mimetype not in ALLOWED_UPLOAD_MIME:
            errors["avatar"] = "That file's type does not match its extension."
        else:
            upload.stream.seek(0, 2)
            size = upload.stream.tell()
            upload.stream.seek(0)
            if size > LIMITS["upload_max_bytes"]:
                mb = LIMITS["upload_max_bytes"] // (1024 * 1024)
                errors["avatar"] = f"Avatar must be {mb} MB or smaller."
            else:
                cleaned["avatar_bytes"] = size

    return cleaned, errors


# Order used to move focus to the FIRST invalid field, matching DOM order.
FIELD_ORDER = [
    "full_name", "username", "email", "phone",
    "password", "password_confirm", "age", "postcode",
    "contact_pref", "interests", "bio", "avatar", "terms",
]


def first_invalid(errors: dict) -> str | None:
    for name in FIELD_ORDER:
        if name in errors:
            return name
    return next(iter(errors), None)
