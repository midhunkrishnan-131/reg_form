# Multi-step registration form + Flask server

```
pip install flask
FORM_SECRET=$(python3 -c "import secrets;print(secrets.token_hex(32))") python3 app.py
# http://127.0.0.1:5000/
./attack.sh          # in another shell, with the server running
```

| File | What it is |
|---|---|
| `templates/register.html` | The form. Labels, types, native constraints, fieldsets, accessible errors. |
| `validation.py` | Server-side revalidation. The module docstring explains why the rules are duplicated. |
| `app.py` | Routes, HMAC-signed hidden field, server-owned pricing, the XSS demo pair. |
| `static/form.js` | Step navigation. Convenience only — the form works without it. |
| `attack.sh` | Every bypass in one script. |
| `ATTACK_LOG.md` | Recorded results + the 250-word write-up. |

`/echo-vulnerable` in `app.py` is deliberately unsafe and exists only to
demonstrate the XSS difference. Delete it before this goes anywhere real.
