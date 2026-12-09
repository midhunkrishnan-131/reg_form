#!/usr/bin/env bash
# attack.sh - run every bypass in the brief against the local server.
# Usage:  python3 app.py &   then   ./attack.sh
set -u
BASE="${BASE:-http://127.0.0.1:5000}"

# Pull the signed hidden field straight out of the page, exactly as a
# scripted attacker would.
page=$(curl -s "$BASE/")
PAYLOAD=$(printf '%s' "$page" | grep -o 'name="plan_payload" value="[^"]*"' | sed 's/.*value="//;s/"//')
SIG=$(printf '%s' "$page" | grep -o 'name="plan_sig" value="[^"]*"' | sed 's/.*value="//;s/"//')

hr() { printf '\n%s\n%s\n%s\n' "======================================================================" "$1" "======================================================================"; }
# Print status line plus only the error text, so the log stays readable.
post() {
  curl -s -w '\nHTTP_STATUS: %{http_code}\n' "$@" \
    | grep -E 'HTTP_STATUS|Error:|Submission rejected|problems with this form|problem with this form|<h1>' \
    | sed 's/<[^>]*>//g;s/&#9888;//;s/&#39;/'"'"'/g;s/^ *//;/^$/d'
}

hr "CONTROL: a completely valid submission"
post -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  -F "full_name=Ada Lovelace" -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=email" -F "interests=security" -F "interests=backend" \
  -F "bio=Writes notes on the Analytical Engine." -F "terms=accepted"

hr "#10  DevTools: required attributes deleted, maxlength raised"
# Deleting required in DevTools produces a POST with those fields empty or
# missing. Raising maxlength produces an over-long value. This is byte-for-byte
# the same request; DevTools is just a slower way to build it.
LONG=$(python3 -c "print('A'*400)")
post -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  -F "full_name=$LONG" -F "username=" -F "email=" -F "phone=" \
  -F "password=" -F "password_confirm=" -F "age=" -F "postcode=" \
  -F "terms="

hr "#11  DevTools: hidden field edited (free -> team, price tampering)"
post -X POST "$BASE/register" \
  -F "plan_payload=team|$(date +%s)" -F "plan_sig=$SIG" \
  -F "full_name=Ada Lovelace" -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=email" -F "interests=security" -F "terms=accepted"

hr "#11b Hidden field removed entirely"
post -X POST "$BASE/register" \
  -F "full_name=Ada Lovelace" -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=email" -F "interests=security" -F "terms=accepted"

hr "#12  curl: browser bypassed entirely, every field invalid"
post -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  -F "full_name=A" -F "username=no spaces allowed!" -F "email=not-an-email" \
  -F "phone=555CALLNOW" -F "password=short" -F "password_confirm=different" \
  -F "age=11" -F "postcode=!" -F "contact_pref=carrier_pigeon" \
  -F "interests=admin" -F "terms=nope"

hr "#12b curl: values outside the allow-lists only (radio/checkbox injection)"
post -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  -F "full_name=Ada Lovelace" -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=root" --form-string "interests=<img src=x onerror=alert(1)>" -F "terms=accepted"

hr "#13a XSS reflected through a DELIBERATELY VULNERABLE render (Markup(), no escaping)"
curl -s -X POST "$BASE/echo-vulnerable" \
  --data-urlencode 'full_name=<script>alert(1)</script>' | grep -A1 '<h1>'

hr "#13b THE FIX: same input through the normal autoescaped render"
curl -s -X POST "$BASE/echo" \
  --data-urlencode 'full_name=<script>alert(1)</script>' | grep -A1 '<h1>'

hr "#13c And through the real success page, end to end"
curl -s -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  --form-string 'full_name=<script>alert(1)</script>' -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=email" -F "interests=security" -F "terms=accepted" \
  | grep -i 'script\|<dd>' | head -4

hr "#14  Upload: wrong file type, renamed to .png (accept= bypassed)"
printf '%%PDF-1.4 not really an image' > /tmp/evil.png
post -X POST "$BASE/register" \
  -F "plan_payload=$PAYLOAD" -F "plan_sig=$SIG" \
  -F "full_name=Ada Lovelace" -F "username=ada_l" -F "email=ada@example.com" \
  -F "phone=+44 20 7946 0958" -F "password=correct-horse-battery" \
  -F "password_confirm=correct-horse-battery" -F "age=36" -F "postcode=NW1 4NP" \
  -F "contact_pref=email" -F "interests=security" -F "terms=accepted" \
  -F "avatar=@/tmp/evil.png;type=application/pdf"

echo
