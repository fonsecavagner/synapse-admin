# LOLBAS, GTFOBins, and MITRE ATT&CK: signature suitability

## Assessment

**Conclusion: No—not as known-malicious-script signature databases.** These are catalogs/modeling resources about legitimate tools and adversary behavior, not collections of arbitrary malicious script samples or exact content fingerprints. They can inform defensive screening heuristics: identify references to known dual-use executables, suspicious function/argument patterns, or behaviors aligned to ATT&CK. A match is a lead for contextual analysis, not proof that the submitted plugin/script is malicious.

### Official source excerpts

1. **LOLBAS project repository (primary):** [https://github.com/LOLBAS-Project/LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) — README says: “The goal of the LOLBAS project is to document every binary, script, and library that can be used for Living Off The Land techniques.” Its criteria include Microsoft-signed files with “extra ‘unexpected’ functionality,” useful to an APT or red team; listed capability classes include executing/compiling code, file operations, persistence, credential theft, log evasion/modification, and more. The repository says it maintains YAML files used by the frontend. **Implication:** entries describe legitimate platform files and their potentially abusable capabilities; they are not a corpus of malicious script bodies or byte/content signatures.

2. **GTFOBins official repository (primary):** [https://github.com/GTFOBins/GTFOBins.github.io](https://github.com/GTFOBins/GTFOBins.github.io) — project description: “GTFOBins is a curated list of Unix-like executables that can be used to bypass local security restrictions in misconfigured systems.”

   **Official scope page:** [https://gtfobins.github.io/scope/](https://gtfobins.github.io/scope/) classifies executable functions including shell/command execution, reverse/bind shells, file read/write, upload/download, library load, and privilege escalation. It describes examples and contexts (e.g. unprivileged, sudo, SUID, capabilities). **Implication:** it is about capabilities and circumstances of Unix-like executables, not signatures for arbitrary malicious scripts.

3. **MITRE ATT&CK official site (primary):** [https://attack.mitre.org/](https://attack.mitre.org/) calls ATT&CK “a globally-accessible knowledge base of adversary tactics and techniques based on real-world observations” and says it is used as a foundation for threat models and methodologies.

4. **MITRE ATT&CK Design and Philosophy (official PDF):** [https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf) — introduction calls ATT&CK “a curated knowledge base and model for cyber adversary behavior”; its core components include tactics, techniques, sub-techniques, and documented adversary usage/procedures/metadata. It explicitly states: “ATT&CK is not an exhaustive enumeration of attack vectors against software.” In “Behavioral Analytics Development,” MITRE says behavioral analytics go beyond traditional IoCs or signatures and can identify potentially malicious activity without prior knowledge of adversary tools/indicators; ATT&CK can help construct and test such analytics. The paper also distinguishes malware databases from ATT&CK and explains ATT&CK’s behavior-focused, mid-level role.

### Defensive value and limitations

Use these resources to seed **contextual policy/risk heuristics**: flag a plugin that invokes a documented dual-use binary for an unusual purpose; correlate executable use with arguments, parent process, identity/privilege context, file/network effects, and expected plugin function; map observed behavior to ATT&CK for detection coverage or triage. None of the catalogs alone determines intent. These tools also have ordinary benign uses, and presence in source text, a filename, or a technique mapping can be innocent (documentation, admin automation, test code, or legitimate functionality), so naive denylisting risks false positives and disruption.

They do not comprehensively enumerate malicious scripts, encode exact malicious content, or establish that arbitrary code is harmful. Malicious scripts may use unlisted tools, custom code, obfuscation, or behavior not represented by the catalogs. Conversely, listing a legitimate binary or ATT&CK technique does not make every use malicious. Therefore these datasets are useful as **one input to defense-in-depth review**, but unsuitable as standalone pre-delivery known-malware signatures or a verdict engine.

## Scope / gaps

This is a bounded review of official project/repository and MITRE material only. It assesses stated scope and suitability, not empirical detection efficacy, completeness, or the behavior of any particular plugin. YARA, ClamAV, AMSI, and Defender are outside this review as assigned.
