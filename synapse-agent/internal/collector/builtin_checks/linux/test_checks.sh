#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Focused regression tests for the four Linux checks; requires only POSIX tools.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=${TMPDIR:-/tmp}/synapse-checks-test.$$
trap 'rm -rf "$TMP"' 0 HUP INT TERM
mkdir -p "$TMP/bin" "$TMP/sap"
fail() { echo "FAIL: $*" >&2; exit 1; }
contains() { printf '%s\n' "$1" | grep -F "$2" >/dev/null || fail "expected '$2' in: $1"; }
not_contains() { printf '%s\n' "$1" | grep -F "$2" >/dev/null && fail "unexpected '$2' in: $1" || :; }

cat > "$TMP/bin/smartctl" <<'MOCK'
#!/bin/sh
case "$1" in
  --scan) [ "${SMART_SCAN_FAIL:-0}" = 1 ] && exit 2; echo '/dev/fake -d sat'; exit 0;;
  -H) echo 'SMART overall-health self-assessment test result: PASSED'; exit "${SMART_H_RC:-0}";;
  -A)
    case "${SMART_TEMP_STYLE:-ata}" in
      ata) printf 'ID# ATTRIBUTE_NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW_VALUE\n194 Temperature_Celsius 0x0022 072 055 000 Old_age Always - %s\n' "${SMART_TEMP:-42}";;
      nvme) echo "Temperature: ${SMART_TEMP:-42} Celsius";;
    esac
    exit 0;;
esac
exit 2
MOCK
cat > "$TMP/bin/db2ilist" <<'MOCK'
#!/bin/sh
[ "${DB2_LIST_FAIL:-0}" = 1 ] && exit 2
echo db2inst1
MOCK
cat > "$TMP/bin/pgrep" <<'MOCK'
#!/bin/sh
[ "${PGREP_OUTPUT:-}" = multiline ] && printf '2\n0\n' || printf '%s\n' "${PGREP_OUTPUT:-0}"
exit "${PGREP_RC:-0}"
MOCK
cat > "$TMP/bin/dsmc" <<'MOCK'
#!/bin/sh
exit 0
MOCK
chmod +x "$TMP/bin/"*
PATH="$TMP/bin:/usr/bin:/bin"
export PATH

out=$(SMART_H_RC=8 SMART_TEMP=63 "$HERE/smart_disks.sh")
contains "$out" '2 "Synapse: Disk SMART Health"'
contains "$out" 'failed=1'
contains "$out" 'max_temp_c=63C'
out=$(SMART_SCAN_FAIL=1 "$HERE/smart_disks.sh")
contains "$out" '2 "Synapse: Disk SMART Health"'
contains "$out" 'SMART scan falhou'
out=$(SMART_TEMP_STYLE=nvme SMART_TEMP=56 "$HERE/smart_disks.sh")
contains "$out" '1 "Synapse: Disk SMART Health"'
contains "$out" 'max_temp_c=56C'
out=$(SMART_H_RC=0 SMART_TEMP=40 "$HERE/smart_disks.sh")
contains "$out" '0 "Synapse: Disk SMART Health"'

out=$(DB2_LIST_FAIL=1 "$HERE/db2_status.sh")
contains "$out" '2 "Synapse: IBM DB2"'
# pgrep exit 1 is its normal no-match condition, without fallback echo duplication.
out=$(PGREP_RC=1 PGREP_OUTPUT=0 "$HERE/db2_status.sh")
contains "$out" 'running_procs=0'
[ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" -eq 1 ] || fail 'DB2 emitted duplicate lines'
out=$(PGREP_RC=2 "$HERE/db2_status.sh")
contains "$out" '2 "Synapse: IBM DB2"'

out=$(SAP_ROOT="$TMP/sap" PGREP_RC=1 "$HERE/sap_hana.sh")
[ -z "$out" ] || fail 'SAP no-match should remain quiet/absent'
out=$(SAP_ROOT="$TMP/sap" PGREP_RC=2 "$HERE/sap_hana.sh")
contains "$out" '2 "Synapse: SAP HANA"'
out=$(PGREP_OUTPUT=2 "$HERE/tsm_backup.sh")
contains "$out" '0 "Synapse: TSM Backup" dsmc_procs=2'
out=$(PGREP_RC=2 "$HERE/tsm_backup.sh")
contains "$out" '2 "Synapse: TSM Backup"'
[ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" -eq 1 ] || fail 'TSM emitted duplicate lines'
echo 'All focused builtin-check tests passed.'
