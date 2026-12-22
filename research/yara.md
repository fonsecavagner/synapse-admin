# YARA rules as a pre-send script screen

**Verdict:** YARA is a practical supplemental known-malicious/script-indicator screen for administrator-authored plugins if the submitted content can be scanned as bytes without execution. Maintained rule sources explicitly include PowerShell, VBS/JS combinations, and script-based webshells. It is not a complete malware verdict or a guarantee of safety. The evidence supports a pilot that treats matches as a review/block signal and misses as inconclusive; it does not establish detection efficacy for Synapse’s particular plugin corpus.

## What the engines cover

YARA describes itself as helping researchers identify/classify malware from textual or binary patterns. Its official documentation says each rule combines strings and a Boolean expression. The CLI accepts a file as its target; no script execution is described or required for file scanning. [1] In practical terms, source text can be scanned as file content, but YARA does not understand arbitrary program intent merely because a file is a script.

Maintained repositories demonstrate actual script-oriented rules:

- Neo23x0/signature-base’s `gen_powershell_susp.yar` includes a rule described as “Detects suspicious PowerShell code,” with strings for suspicious download/launch patterns; further down it labels rules “Detects suspicious PowerShell script in combo with VBS or JS.” One condition specifically requires file size below 2 KB and matches one of its indicators. This is evidence of targeted patterns, not complete language coverage. [4]
- Yara-Rules/rules contains a large `webshells/WShell_THOR_Webshells.yar` file with PHP, JSP, ASP, and other webshell signatures. Its visible rule examples identify individual webshells via strings and conditions. The file says rules will be updated frequently, but its header revision is 2015-01-22, so the file’s cadence claim cannot be assumed to describe current per-file freshness. [5]
- The Yara-Rules repository README classifies rules in multiple categories, including malware, webshells, malicious documents, exploit kits, and deprecated rules. It requires YARA 3.0+ “for most” rules, partly because they use the `pe` module. This is a heterogeneous, file-oriented ruleset, not a dedicated general-purpose script policy pack. [3]

Neither repository establishes universal coverage of every plugin language or every malicious behavior. Rule examples capture known families, artifacts, or suspicious indicators. A novel payload, obfuscation, encryption, generated-at-runtime behavior, or a malicious action lacking the rule’s selected strings/structure may not match. Benign administrative scripts can share suspicious patterns and false-positive. No measured recall or precision for Synapse plugins was found in the reviewed sources.

## Provenance, licensing, and freshness

Yara-Rules/rules describes itself as a community repository collecting rules and says its ruleset is GPLv2; the GitHub page identifies a GPL-2.0 license. Its README invites pull requests and categorizes content. Current update interval or service-level freshness is not stated. The repository page reported 1,796 commits at review. [2] [3]

Neo23x0/signature-base describes itself as the YARA signature and IOC database for LOKI and THOR Lite, focused on high-quality rules with minimal false positives. It accepts pull requests and reports active development. Its license changed on 2021-08-13 to Detection Rule License (DRL) 1.1; it says exceptions may exist where a YARA rule explicitly specifies another license in its `license` metadata. The reviewed PowerShell rule metadata uses DRL 1.1 and includes author/date/source references. Review the current LICENSE and each rule’s metadata before redistribution or embedding, rather than assuming GPL/DRL are interchangeable. GitHub reported 2,954 commits, but that count alone does not prove an update schedule. [4] [6]

YARA-X is VirusTotal’s Rust rewrite/re-incarnation, licensed BSD-3-Clause. Its README says the goal is replacement and says VirusTotal has run it in production scanning billions of files. Official YARA-X docs also document differences and incomplete features; notably, its API is not a drop-in replacement and process scanning is not implemented there. Rule compatibility must be tested with the selected engine/version. [7] [8]

## Safe ingestion and operational fit

Do not confuse **untrusted rule source** with **untrusted compiled rules**. YARA’s official CLI documentation explicitly warns: “Using compiled rules from untrusted sources can lead to the execution of malicious code in your computer.” It calls the `-C` flag an intentional security measure. Therefore, obtain source from controlled repositories, review and compile it in an isolated build pipeline, pin revisions and hashes, and do not consume third-party compiled rule artifacts. [9] This warning concerns compiled rule inputs; scanning administrator-submitted plugin bytes is a separate operation. Keep the scanner/parser process isolated as ordinary defense-in-depth.

Performance is manageable but not automatic. YARA offers a per-scan timeout (`-a`/`--timeout`), a file-size skip limit for directory scans, thread count, fast matching, and a maximum number of strings per rule. Its docs note compiled rules load faster than recompiling source each invocation. Use limits, benchmark the actual curated ruleset against representative largest plugins, and fail closed or route timeouts/errors to a defined review path. [9] YARA-X reports better performance than YARA for regular expressions and complex hex patterns in its comparison guide, but performance varies by rules and files; do not infer a Synapse-specific latency bound from that claim. [8]

A sensible role is a low-cost known-indicator layer before agent submission: run over the exact submitted bytes, record engine/ruleset revision and match names, quarantine or require human review on hits, and retain an explicit “no match is not approval” policy. Rule licensing, false positives, version compatibility, updates, and timeout behavior are release criteria.

## Sources and exact excerpts

[1]: https://yara.readthedocs.io/en/stable/ "YARA official documentation"
> “YARA is a tool aimed at (but not limited to) helping malware researchers to identify and classify malware samples.”
> “Each description, a.k.a. rule, consists of a set of strings and a boolean expression which determine its logic.”

[2]: https://github.com/Yara-Rules/rules "Yara-Rules/rules repository"
> “Our Yara ruleset is under the GNU-GPLv2 license”
> “different Yara signatures are compiled, classified and kept as up to date as possible”

[3]: https://github.com/Yara-Rules/rules/blob/master/README.md "Yara-Rules/rules README"
> “Yara **version 3.0** or higher is required for most of our rules to work.”
> “Malware … specialised toward the identification of well-known malware.”

[4]: https://github.com/Neo23x0/signature-base/blob/master/yara/gen_powershell_susp.yar "Signature-base PowerShell rules"
> `description = "Detects suspicious PowerShell code"`
> `description = "Detects suspicious PowerShell script in combo with VBS or JS "`
> `condition: filesize < 2KB and 1 of them`

[5]: https://github.com/Yara-Rules/rules/blob/master/webshells/WShell_THOR_Webshells.yar "Yara-Rules webshell signatures"
> “We will frequently update this file with new rules rated TLP:WHITE”
> Example metadata: `description = "Web Shell - file Jspspyweb.jsp"`

[6]: https://github.com/Neo23x0/signature-base "Neo23x0/signature-base repository"
> “Signature-Base is the YARA signature and IOC database for our scanners LOKI and THOR Lite”
> “On 13.08.2021 this repository switched its license to ‘Detection Rule License (DRL) 1.1’”

[7]: https://github.com/VirusTotal/yara-x "VirusTotal YARA-X repository"
> “YARA-X is a re-incarnation of YARA”
> “The ultimate goal of YARA-X is replacing YARA as the default pattern matching tool for malware researchers.”

[8]: https://virustotal.github.io/yara-x/docs/intro/yara-x-vs-yara/ "YARA-X versus YARA"
> “The YARA-X C/C++, Python, and Golang APIs are not compatible with their YARA counterparts.”
> “Process scanning is not implemented in YARA-X yet.”

[9]: https://yara.readthedocs.io/en/stable/commandline.html "YARA command-line documentation"
> “Using compiled rules from untrusted sources can lead to the execution of malicious code in your computer.”
> “For YARA it is faster to load compiled rules than compiling the same rules over and over again.”
> CLI option documented: `-a <seconds> --timeout=<seconds>` — “Abort scanning after a number of seconds has elapsed.”
