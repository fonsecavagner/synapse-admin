#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Docker Engine Detailed Metrics
import json, shutil, subprocess, sys
if not shutil.which("docker"):
    sys.exit(0)
try:
    out = subprocess.check_output(["docker", "info", "--format", "{{json .}}"], timeout=3, stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
    info = json.loads(out)
except Exception:
    sys.exit(0)
running = int(info.get("ContainersRunning") or 0)
paused = int(info.get("ContainersPaused") or 0)
stopped = int(info.get("ContainersStopped") or 0)
images = int(info.get("Images") or 0)
st = 0 if (paused == 0) else 1
print(f'{st} "Synapse: Docker Engine Info" running={running}|paused={paused};1;5|stopped={stopped}|images={images} Docker: {running} ativos, {paused} pausados, {stopped} parados, {images} imagens')
