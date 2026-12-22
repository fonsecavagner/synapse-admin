#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Ceph Cluster Health
command -v ceph >/dev/null 2>&1 || exit 0
[ -r /etc/ceph/ceph.conf ] || exit 0
OUT=$(ceph health 2>/dev/null | head -n 1) || exit 0
[ -z "$OUT" ] && exit 0
ST=0
case "$OUT" in
  HEALTH_OK*) ST=0 ;;
  HEALTH_WARN*) ST=1 ;;
  *) ST=2 ;;
esac
echo "$ST \"Synapse: Ceph Cluster\" ceph_status=${ST} ${OUT}"
