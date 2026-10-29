#!/usr/bin/env bash
# Quick checks that a deployed portal is reachable, locked down and healthy.
#   bash deploy/smoke-test.sh https://cadence.example.com
# Run it from a network listed in STAFF_IPS: from anywhere else the portal itself answers 403 by design
# (only /healthz and customer completion-report links are open), so most checks would just show that.
# It does not sign in. Do the signed-in checks by hand (DEPLOY_AWS.md section 7).
set -uo pipefail

URL="${1:?Usage: smoke-test.sh https://your-address}"
URL="${URL%/}"
HOST="${URL#*://}"; HOST="${HOST%%/*}"
PASS=0; FAIL=0

code()  { curl -s -o /dev/null -w "%{http_code}" --max-time 15 "$@" 2>/dev/null || echo 000; }
check() {  # description, actual, regex of acceptable values
  if [[ "$2" =~ ^($3)$ ]]; then printf "  PASS  %-62s (%s)\n" "$1" "$2"; PASS=$((PASS+1)); else printf "  FAIL  %-62s (got %s, wanted %s)\n" "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi
}

echo "Checking $URL"
check "health check answers"                                  "$(code "$URL/healthz")" "200"
check "plain http is redirected to https"                     "$(code "http://$HOST/healthz")" "30[1-8]"
check "the data file is not downloadable (/data/db.json)"     "$(code "$URL/data/db.json")" "403|404"
check "the settings file is not downloadable (/.env)"         "$(code "$URL/.env")" "403|404"
check "the server code is not downloadable (/server.js)"      "$(code "$URL/server.js")" "403|404"
check "the API refuses an anonymous caller (/api/data)"       "$(code "$URL/api/data")" "401|403"
check "the audit log refuses an anonymous caller"             "$(code "$URL/api/audit")" "401|403"
check "a webhook without its secret is refused"               "$(code -X POST -H 'Content-Type: application/json' -d '{}' "$URL/api/webhook/notetaker")" "401|403|503"

HEADERS="$(curl -s -I --max-time 15 "$URL/healthz" 2>/dev/null || true)"
echo "$HEADERS" | grep -qi '^strict-transport-security' && { echo "  PASS  HSTS header is sent"; PASS=$((PASS+1)); } || { echo "  FAIL  HSTS header is sent"; FAIL=$((FAIL+1)); }
echo "$HEADERS" | grep -qi '^x-powered-by'              && { echo "  FAIL  the framework banner (X-Powered-By) is hidden"; FAIL=$((FAIL+1)); } || { echo "  PASS  the framework banner (X-Powered-By) is hidden"; PASS=$((PASS+1)); }

echo
echo "Passed: $PASS   Failed: $FAIL"
if [ "$FAIL" -ne 0 ]; then
  echo "If most checks show 403, you are probably running this from outside STAFF_IPS."
  exit 1
fi
