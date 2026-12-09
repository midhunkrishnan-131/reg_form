# Attacking my own registration form

Reproduce everything with:

```
python3 app.py &
./attack.sh
```

**A note on method.** This sandbox has no browser, so #9, #10 and #11 could not be
clicked through in DevTools. That turns out not to weaken the result, because it
*is* the result: DevTools and curl produce the same HTTP request. Deleting
`required` in the inspector and then clicking submit sends a POST with empty
fields — which is exactly what `curl -F "username="` sends. The server cannot
tell the two apart and does not need to. For #9 I show the markup the browser
receives before any script runs; for #10, #11 and #12 I send the precise request
each manipulation would produce.

---

## #9 — Disable JavaScript, submit invalid data

**What happens: the form still works, and native validation still blocks the
submit.** Constraint validation (`required`, `pattern`, `minlength`, `min`/`max`)
is implemented in the browser's HTML engine, not in JavaScript. Turning JS off
does not turn it off.

What changes is the multi-step behaviour, which is the only part that was ever
JS. Served markup, before any script executes:

```
step sections served:        3
sections with hidden attr:   0
CSS rule that hides steps:   html.js .step[hidden] { display: none; }
```

The steps are hidden only once `form.js` adds `.js` to `<html>`. With JS off,
all three steps render as one long page, every control is reachable, and the
form submits normally to `/register`.

This ordering is deliberate and it fixes a real bug. If steps were hidden by
default, a `required` field inside a `display:none` container would be
unfocusable, and the browser would refuse to submit while logging
*"An invalid form control with name='x' is not focusable"* to a console the user
never opens — a form that silently does nothing when you press the button.

Attribute coverage in the served HTML:

```
required attributes:          14
pattern attributes:            3   (each with a matching title: 3)
minlength/maxlength/min/max:  16
placeholder= used anywhere:    0
fieldsets / legends:           2 / 2
autocomplete: name, username, email, tel, postal-code, new-password ×2
```

**But:** none of that is a security control. It only stops honest mistakes.

---

## #10 — DevTools: delete `required`, raise `maxlength`, submit

Removing an attribute in the inspector removes it from the live DOM, so the
browser stops objecting and the POST goes out with empty and over-long values.
`maxlength` is a *typing* limit anyway — it never applied to pasted or
script-set values in the first place.

Request sent: `full_name` of 400 characters, every other required field empty.

```
There are 10 problems with this form
Error: Full name must be 70 characters or fewer.
Error: Choose a username.
Error: Enter your email address.
Error: Enter a phone number.
Error: Choose a password.
Error: Enter your age.
Error: Enter your postcode.
Error: Choose how you would like to be contacted.
Error: Choose at least one interest.
Error: You must accept the terms to create an account.
HTTP_STATUS: 400
```

**Result: rejected.** Note the last two. The radio group and the checkbox group
submit *no key at all* when nothing is selected, so on the server "missing" and
"blank" have to be treated identically — `_s()` in `validation.py` returns `""`
for an absent key precisely so a deleted field can never read as a pass.

---

## #11 — Edit a hidden field and submit

The hidden field is `plan`, and the obvious attack is `free` → `team`.

**Tampered value:**

```
Submission rejected. This form has been modified in transit and was rejected.
HTTP_STATUS: 400
```

**Hidden field deleted entirely:**

```
Submission rejected. Missing form integrity token. Please reload the page and try again.
HTTP_STATUS: 400
```

Two defences, deliberately independent:

1. The field is HMAC-signed over `plan|issued_at`, verified with
   `hmac.compare_digest`, with a one-hour TTL so a captured token is not
   reusable forever.
2. **The price is never in the form at all.** Even a validly signed `team`
   only selects a key; `VALID_PLANS[plan]` resolves the amount server-side.

Defence 2 is the more important one. Signing stops *this* tampering; refusing to
accept client-supplied money stops the entire class of bug, including the
version of it you ship next year having forgotten the signature exists.

---

## #12 — Bypass the browser entirely with curl

Every field invalid at once — no page load, no JS, no DevTools:

```
Error: Full name must be at least 2 characters.
Error: Username must be 3-20 characters, letters, numbers and underscores only.
Error: Enter an email address in the format name@example.com.
Error: Enter a phone number using digits, spaces, hyphens or brackets, optionally starting with +.
Error: Password must be at least 12 characters.
Error: You must be at least 18 to register.
Error: Enter a valid postcode.
Error: Choose how you would like to be contacted.
Error: One or more selected interests are not valid options.
Error: You must accept the terms to create an account.
HTTP_STATUS: 400
```

And the subtler one — everything well-formed, but the radio and checkbox values
are options that were never on the page (`contact_pref=root`,
`interests=<img src=x onerror=alert(1)>`):

```
There are 2 problems with this form
Error: Choose how you would like to be contacted.
Error: One or more selected interests are not valid options.
HTTP_STATUS: 400
```

**Result: rejected**, because both groups are checked against an allow-list
rather than merely "is this a non-empty string". A `<select>` or radio group is a
*suggestion* of the valid values, never an enforcement of them.

Control, for contrast — a valid submission returns **200** and the success page.

---

## #13 — `<script>alert(1)</script>` in the name field

`app.py` carries two render paths so the difference is visible side by side.

**Vulnerable** (`/echo-vulnerable`, wraps the value in `Markup()` to defeat
autoescaping):

```html
<h1>Welcome back</h1>
<p id="echo"><script>alert(1)</script></p>
```

**Does it execute? Yes.** The tag is reflected into the document intact; a
browser parses it as a script element and runs it.

**The fix** (`/echo`, the same template with autoescaping left alone):

```html
<h1>Welcome back</h1>
<p id="echo">&lt;script&gt;alert(1)&lt;/script&gt;</p>
```

And end to end through the real success page:

```html
<dt>Name</dt><dd>&lt;script&gt;alert(1)&lt;/script&gt;</dd>
```

`<` and `>` become `&lt;` and `&gt;`, so the browser renders the text the user
typed and parses nothing. **Does not execute.**

The fix is *contextual output encoding*, and three things about it matter:

- **It belongs at output, not input.** Sanitising on the way in means storing a
  mangled name, and it breaks the moment the same data is rendered into a
  different context. `O'Brien` and `Müller <the second>` are legitimate names.
- **Jinja autoescapes `.html` templates by default.** The vulnerability here
  required me to *opt out* with `Markup()`. The realistic production failure is
  someone adding `|safe` to make some markup render, and that filter is the
  thing to grep for in review.
- **Escaping is context-specific.** HTML-escaping is correct inside element
  text. Interpolating user data into a `<script>` block, a `style`, an `href`,
  or an event handler attribute needs different rules — and in the `href` case,
  `javascript:` URLs are still live even when every angle bracket is escaped.

---

## #14 — Upload: `accept=` bypassed

`accept="image/png,image/jpeg,image/webp"` filters the OS file picker. The user
can switch it to "All files", and curl has no picker at all. Sent a non-image
renamed `evil.png` with `Content-Type: application/pdf`:

```
There is 1 problem with this form
Error: That file's type does not match its extension.
HTTP_STATUS: 400
```

Rejected on extension, declared MIME, and byte length — plus
`MAX_CONTENT_LENGTH` as a hard cap *before* the body is parsed, so an oversized
upload cannot be used to exhaust memory. The stated 2 MB limit is in the hint
text next to the field, because discovering a size limit after a slow upload is
a design failure rather than a security one.

A production version would also sniff magic bytes, re-encode the image rather
than trusting it, generate its own filename, and serve uploads from a separate
origin. The declared `Content-Type` is attacker-controlled too.

---

## Summary

| # | Attack | Blocked by | Status |
|---|--------|-----------|--------|
| 9 | JS disabled | native validation (client) + server | 400 |
| 10 | `required` deleted, `maxlength` raised | server only | 400 |
| 11 | hidden field edited | HMAC + server-side price lookup | 400 |
| 11b | hidden field deleted | missing-token check | 400 |
| 12 | curl, all fields invalid | server only | 400 |
| 12b | out-of-range radio/checkbox values | allow-lists | 400 |
| 13 | `<script>` in name | output escaping | rendered inert |
| 14 | bad file type via curl | ext + MIME + size | 400 |

Every attack after #9 was stopped by the server and **only** by the server. The
client-side layer contributed nothing to any of them.

---

## "A candidate tells you their form is secure because it validates on the client. What do you say?"

I'd say the client-side validation is good work and it isn't security, and those
two statements don't conflict.

Then I'd show them rather than argue. Open DevTools, delete `required`, submit.
Or skip the browser entirely: `curl -X POST` with whatever body I like. The form
is not a door into the application — it's a suggestion about what a request
might look like. The real interface is an HTTP endpoint accepting bytes from
anyone on the internet, and the attacker was never going to load the page. Every
rule that lives only in the browser lives on the attacker's computer, and code
you hand to your attacker is not a control.

I'd want to know whether it's a vocabulary slip or a mental model, because
"validation" covers two jobs that share a word. On the client it's UX: fast
feedback so nobody fills eleven fields to learn the phone number was wrong —
worth building, and the form above is worse without it. On the server it's
integrity: the last place anyone can enforce anything. Keep both, duplicate the
rules deliberately, and write down why the duplication is correct so the next
person doesn't DRY it away.

Then I'd push past input shape, because the interesting failures aren't there.
Which fields are authorisation decisions wearing a form field's clothes — a
hidden plan, an `is_admin`, a price? Those are never the client's to state. And
where does this data get rendered later? Output encoding is a separate defence,
in a separate place, against a separate class of bug.

Good instincts. Half the picture.
