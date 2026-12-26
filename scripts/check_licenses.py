#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Reject dependency licenses outside the project's open-source license policy."""
import json
import subprocess
import sys

# AGPL-3.0 is intentional for this project; dependencies must remain open source.
# Include common OSI/free-software identifiers and common metadata spellings.
ALLOWED = {
    "Apache 2.0", "Apache License 2.0", "Apache-2.0", "Apache Software License",
    "BSD", "BSD License", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear",
    "ISC", "ISC License", "MIT", "MIT License", "Mozilla Public License 2.0 (MPL 2.0)",
    "MPL-2.0", "PSF", "PSFL", "Python Software Foundation License", "Python Software Foundation",
    "Public Domain", "Unlicense", "CC0-1.0", "0BSD", "Zlib", "Zlib License",
    "LGPL", "LGPLv2", "LGPLv2.1", "LGPLv3", "LGPL-2.1", "LGPL-3.0",
    "GPL", "GPLv2", "GPLv2+", "GPLv3", "GPLv3+", "GPL-2.0", "GPL-2.0+",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only",
    "AGPL-3.0-or-later", "BSD-2-Clause AND PSF-2.0", "BSD-3-Clause AND MIT",
    "MIT AND PSF-2.0", "Apache-2.0 OR BSD-2-Clause", "MIT OR Apache-2.0",
    "MIT-0", "Apache-2.0 OR BSD-3-Clause", "BSD License; Copyright",
    "ISC License (ISCL)", "BSD-derived (http://www.repoze.org/LICENSE.txt)",
    "BSD License; BSD-3-Clause", "MIT; MIT License", "Apache Software License; Apache-2.0",
    "MIT; Apache-2.0", "MPL-2.0 AND MIT", "Apache 2.0; Apache Software License",
}

def main():
    import re
    lock = open("requirements.lock", encoding="utf-8").read()
    locked = sorted({m.group(1).replace("_", "-") for m in re.finditer(r"^([A-Za-z0-9_.-]+)==", lock, re.MULTILINE)})
    result = subprocess.run([sys.executable, "-m", "piplicenses", "--format=json", "--packages", *locked], check=True, capture_output=True, text=True)
    packages = json.loads(result.stdout)
    bad = [(p["Name"], p.get("License", "UNKNOWN")) for p in packages if not any(allowed.lower() in p.get("License", "UNKNOWN").strip().lower() for allowed in ALLOWED)]
    if bad:
        print("Unreviewed or disallowed dependency license(s):", file=sys.stderr)
        for name, license_name in bad:
            print(f"  {name}: {license_name}", file=sys.stderr)
        print("Review the license and update ALLOWED explicitly if compatible with AGPL-3.0.", file=sys.stderr)
        return 1
    print(f"License policy passed for {len(packages)} installed distributions.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
