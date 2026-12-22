# ClamAV signature screening of administrator-authored scripts

**Verdict: practical as a supplemental known-malware gate, not as a security guarantee.** ClamAV can scan plugin/script files as ordinary file content, and its maintained databases include content-pattern and hash signatures. A standalone `clamscan` step before delivery can reject positive detections without executing scripts. Coverage is contingent on signatures matching the actual content and ClamAV successfully reading the file; it does not analyze script behavior by running it or prove that undetected files are safe.

## What it can scan and how

ClamAV’s signature manual says signatures “differentiate clean and malicious/unwanted files,” and describes primarily text-based ClamAV-specific formats, along with YARA-format signature support. It lists body/content signatures (`.ndb`, `.ldb`, `.cdb`, `.cbc`) and hash signatures (`.hdb`, `.hsb`, `.mdb`, etc.). Body signatures match byte sequences rather than only a file hash. This supports detection of known malicious script content when a definition matches, including content that is not an executable binary. It does not mean that every language, script construct, or malicious behavior has a dedicated detector. [1]

ClamAV’s official features page explicitly lists HTML among supported special formats, and the signature manual describes scanning normalized HTML and text. That is evidence of text-like file handling, not a promise to emulate arbitrary script interpreters, resolve runtime behavior, or inspect every plugin package/dependency. Other listed formats can be extracted, but the same page warns: “We cannot guarantee that we can unpack or extract every version or variant” of formats, especially changing packing and obfuscation. [2]

For a catalog gate, use `clamscan --database=<directory> <staged-file>` or scan a staging directory. `clamscan` uses libclamav and does not require a daemon; it builds an engine and loads the database on each invocation. `clamd` is a multi-threaded daemon that uses libclamav and requires a database; `clamdscan` is its client and requires a running daemon. Never invoke a script interpreter or plugin loader as part of this scan. Handle clean, infected, and scan-error/limit-exceeded outcomes distinctly; do not treat an unreadable or skipped file as clean. [3]

## Definitions, freshness, and deployment

`freshclam` downloads and updates the official signature databases and requires a valid `freshclam.conf`. Official docs say it initially downloads requested databases, then applies downloaded CDIFFs to update existing databases; a corrupt database is replaced with a full download. ClamAV’s CVD FAQ says its virus database is “usually updated once or twice per day.” The docs describe daily updating, not a real-time guarantee. Gate service should monitor successful updates, database age/version, and scan errors, and fail closed or hold delivery when signature freshness is outside policy. [4] [5]

The official documentation permits internal/private mirroring. For many clients it recommends a proxy or a private mirror; `cvdupdate` can maintain CVD and CDIFF files, while a mirror updated by `freshclam` can serve whole CVD/CLD databases. This is a deployment option for controlled internal distribution, not evidence that unrestricted public republication is permitted. No extra local mirror is required for a single screening host: install ClamAV and maintain the official database with `freshclam`. [6]

Deployment cost is material: ClamAV’s current official feature page recommends at least 3 GiB RAM and 5 GiB free disk for the application/signatures, in addition to OS requirements. Current platform support and operational needs depend on the installed version and target OS. [2]

## Legal and redistribution position

The ClamAV engine/repository is identified as GPL-2.0, and the upstream README says ClamAV is licensed under GPLv2. GPLv2 permits copying and distribution subject to its terms, including preserving notices and supplying the license; distribution of executable/object code triggers source-code or written-offer requirements. Incorporating or redistributing the engine therefore needs GPL compliance and review of bundled third-party component notices. [7] [8]

The docs expressly support internal/private mirrors and direct users to official `freshclam`/`cvdupdate` delivery. Those facts support internal use and internal mirroring in ClamAV’s intended update model. The sources reviewed do not state a separate, comprehensive license grant or public redistribution policy for repackaging the official signature databases inside a plugin catalog or redistributing them to external agents. Do not infer database rights from the engine’s GPL license. For external redistribution or bundling, obtain and retain applicable current terms/permission from Cisco/Talos or have counsel review. The conservative deployment is to keep definitions on the screening service and deliver only scan outcomes, not database files. [4] [6] [7]

## Accuracy limits and operational risks

False positives remain possible. The CVD FAQ says releases are tested for false positives using the latest stable ClamAV, and advises latest stable versions to avoid problems. It also provides a report route. Therefore quarantine/hold positives for review before permanently rejecting administrator-authored content, and maintain a documented false-positive handling path. [5]

False negatives are inherent to signature detection: a previously unseen, modified, obfuscated, encrypted, packed, or polymorphic script may not match existing definitions. A malicious script may also be assembled dynamically, fetched at runtime, hidden in a container the scanner cannot unpack, or exploit parser/size/depth limits. ClamAV is scanning stored bytes against known rules; it does not establish intent or safely determine effects by executing the code. The upstream feature page’s explicit unpacking disclaimer and the manual’s warning that scanning limits can prevent matching are direct evidence that coverage is not universal. [1] [2]

So ClamAV is a reasonable low-friction **additional known-malware filter** before agent delivery, provided files are scanned in quarantine/staging, the engine and signatures are kept current, and errors/limits block delivery. It is not suitable as the sole control or as a certification that a script is benign.

## Source excerpts

> “Body-based signature content is a definition that matches not based on a hash but based on the specific sequences of bytes exhibited by the target file.” [1]

> “`clamscan` is a command line tool which uses _libclamav_ to scan files and/or directories for viruses. Unlike `clamdscan`, `clamscan` does _not_ require a running `clamd` instance to function.” [3]

> “The tool `freshclam` is used to download and update ClamAV’s official virus signature databases.” [4]

> “The virus database is usually updated once or twice per day.” [5]

> “Use `cvdupdate` to serve whole databases and database patch files from a private mirror” and “Use `freshclam` to serve only whole database files from a private mirror.” [6]

> “ClamAV is licensed for public/open source use under the GNU General Public License, Version 2 (GPLv2).” [7]

> “We cannot guarantee that we can unpack or extract every version or variant of the listed formats.” [2]

## References

[1]: https://docs.clamav.net/manual/Signatures.html "Creating signatures for ClamAV"
[2]: https://www.clamav.net/documents/clamav-third-party-mirror-policy "ClamAV features and policy"
[3]: https://docs.clamav.net/manual/Usage/Scanning.html "Scanning"
[4]: https://docs.clamav.net/manual/Usage/SignatureManagement.html "Signature Testing and Management"
[5]: https://docs.clamav.net/faq/faq-cvd.html "ClamAV Virus Database FAQ"
[6]: https://docs.clamav.net/appendix/CvdPrivateMirror.html "Private Local Mirrors"
[7]: https://github.com/Cisco-Talos/clamav "Cisco-Talos ClamAV repository"
[8]: https://raw.githubusercontent.com/Cisco-Talos/clamav/main/COPYING.txt "GNU General Public License version 2"
