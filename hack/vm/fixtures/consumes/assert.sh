#!/usr/bin/env bash
# Post-conditions for the consumes fixture. fcos-e2e provides MAGUS_SSH_KEY,
# MAGUS_SSH_PORT, and MAGUS_STAGE (day2 | day3 | reboot). Restarts are counted
# as "Started" journal lines for the unit in the current boot.
set -euo pipefail

run() {
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o LogLevel=ERROR -i "$MAGUS_SSH_KEY" -p "$MAGUS_SSH_PORT" \
      core@127.0.0.1 "$@"
}

fail() { echo "assert ($MAGUS_STAGE): $*" >&2; exit 1; }

starts()      { run "sudo journalctl -b UNIT=$1 -o cat --no-pager | grep -c '^Started ' || true"; }
user_starts() { run "sudo journalctl -b USER_UNIT=$1 -o cat --no-pager | grep -c '^Started ' || true"; }
want()        { [ "$2" = "$3" ] || fail "$1: want $3, got $2"; }

uid=1500
user_active() {
  run "sudo -u svc XDG_RUNTIME_DIR=/run/user/$uid systemctl --user is-active magus-rl.service" || true
}

case "$MAGUS_STAGE" in
  day2) consumer=2 rl=1 ;;   # one restart for two changed files; rl started once
  day3) consumer=2 rl=2 ;;   # rl restarted once by rl.conf alone; system untouched
  reboot) consumer=1 rl=1 ;; # fresh boot: everything started once
  *) fail "unknown MAGUS_STAGE" ;;
esac

want "magus-consumer starts"  "$(starts magus-consumer.service)"  "$consumer"
want "magus-declared starts"  "$(starts magus-declared.service)"  "$consumer"
want "magus-bystander starts" "$(starts magus-bystander.service)" 1
want "magus-stopped starts"   "$(starts magus-stopped.service)"   0
want "magus-consumer state"   "$(run systemctl is-active magus-consumer.service || true)" active
want "magus-stopped state"    "$(run systemctl is-active magus-stopped.service || true)"  inactive
run "sudo journalctl -b -u magus-consumer.service -o cat --no-pager" | grep -q 'consumer: v2 mode=2' \
  || fail "consumer did not start with day-2 config"

want "magus-rl starts" "$(user_starts magus-rl.service)" "$rl"
want "magus-rl state"  "$(user_active)" active

echo "assert ($MAGUS_STAGE): consumes fixture post-conditions hold"
