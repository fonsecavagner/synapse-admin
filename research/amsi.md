# Microsoft AMSI and Defender screening evidence

## Assessment

AMSI/Defender can contribute script screening on Windows endpoints, especially when scripts are submitted to supported Windows hosts or inspected by Defender Antivirus with script scanning enabled. Microsoft documents AMSI as an interface through which applications request scans from an antimalware product present on the machine. It does not document a general-purpose, standalone offline service for scanning an arbitrary catalog on a non-Windows server. Cloud-delivered protection is an additional Defender feature and requires enabled configuration plus network connectivity; it is not the defining requirement for every AMSI call. [1] [2] [3] [4]

## Interfaces and scope

Microsoft describes AMSI as a Windows interface standard for apps and services to integrate with an antimalware product “that's present on a machine.” Supported scan techniques include file and memory/stream scanning and session correlation. Windows components listed as integrating include PowerShell (scripts, interactive use, dynamic code evaluation), Windows Script Host, JavaScript/VBScript, and Office VBA. [1]

The developer reference says AMSI APIs consist of enumerations, COM interfaces, and functions that applications call “to request a scan.” The AMSI portal directs application developers and antimalware-product creators to the API reference. The `IAntimalwareProvider` Win32 interface represents the antimalware provider and includes `Scan` for a content stream. This design makes AMSI a host/provider integration boundary, not a vendor-neutral standalone scanning engine. [1] [2] [5]

> “The Windows Antimalware Scan Interface (AMSI) is a versatile interface standard that allows your applications and services to integrate with any antimalware product that's present on a machine.” [1]

For Microsoft Defender Antivirus integration specifically, Microsoft documents supported operating systems as Windows 10 and later and Windows Server 2016 and later. Supported script/content types include PowerShell, JScript, VBScript, Windows Script Host, .NET Framework 4.8+ assemblies, and WMI; Microsoft 365 Apps additionally support JavaScript, VBA, and XLM. Python and Perl are explicitly not currently supported by AMSI. [3]

## Prerequisites and operational limits

To enable AMSI with Defender Antivirus, script scanning must be enabled. Microsoft’s scanning-options page lists script scanning as enabled by default when enabled or not configured; disabling its policy setting disables that scan option. Configuration is through Windows management tools, including Intune, Configuration Manager, Group Policy, PowerShell, or WMI. The feature is Windows-only. [3] [4]

AMSI can inspect content supplied by supported Windows applications at runtime and supports file or memory/stream scan request types at the API level. The cited documentation does not describe an offline server-side command-line catalog scanner that accepts arbitrary scripts and returns verdicts without a Windows host and registered antimalware provider. Thus, do not treat AMSI as a portable library or standalone offline scanner. For any offline use case, claims about availability and verdict behavior would need to be verified against the specific Windows host and installed provider. [1] [2] [5]

Microsoft Defender cloud protection is an optional, recommended enhancement to endpoint protection, not a prerequisite implied by AMSI’s interface definition. Cloud capabilities include cloud metadata/model checks and file submission for detonation/analysis. Microsoft says endpoints must have internet access and reach Microsoft cloud services for proper operation of cloud-delivered protection. Defender cloud configuration and the cited scanning options support Windows only. Consequently, cloud-assisted protection cannot be assumed in a disconnected/offline staging environment. Local protection and cloud verdicts are distinct operational modes. [6] [7]

## Why this is not a universal cross-platform detector

The documented AMSI interface, provider COM API, integration hosts, and Defender scanning configuration target Windows. Defender’s AMSI article explicitly excludes Python and Perl from its current AMSI support list, while cloud protection and scanning-options pages specify Windows as the supported OS. Coverage is therefore constrained by platform, host integration, content type, script-scanning configuration, and the antimalware provider available on that machine. It cannot be generalized to arbitrary languages or non-Windows agents. [1] [3] [4] [6]

## References

[1]: https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal "Antimalware Scan Interface"  
[2]: https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-reference "Antimalware Scan Interface reference"  
[3]: https://learn.microsoft.com/en-us/defender-endpoint/amsi-on-mdav "Anti-malware Scan Interface integration with Microsoft Defender Antivirus"  
[4]: https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus "Configure Microsoft Defender Antivirus scanning options"  
[5]: https://learn.microsoft.com/en-us/windows/win32/api/amsi/nn-amsi-iantimalwareprovider "IAntimalwareProvider interface"  
[6]: https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure "Configure cloud protection in Microsoft Defender Antivirus"  
[7]: https://learn.microsoft.com/en-us/defender-endpoint/configure-network-connections-microsoft-defender-antivirus "Configure and validate Microsoft Defender Antivirus network connections"
