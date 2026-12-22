' Synapse Builtin Check: Windows RDS Licensing KeyPacks via WMI
Option Explicit
Dim wmi, packs, p, total, issued, avail, st
On Error Resume Next
Set wmi = GetObject("winmgmts:\\.\root\cimv2")
If Err.Number <> 0 Then WScript.Quit 0
Set packs = wmi.ExecQuery("SELECT TotalLicenses, IssuedLicenses, AvailableLicenses FROM Win32_TSLicenseKeyPack WHERE KeyPackType <> 2")
If Err.Number <> 0 Then WScript.Quit 0
total = 0 : issued = 0 : avail = 0
For Each p In packs
  total = total + p.TotalLicenses
  issued = issued + p.IssuedLicenses
  avail = avail + p.AvailableLicenses
Next
If total = 0 Then WScript.Quit 0
st = 0
If avail <= 2 Then st = 1
If avail = 0 Then st = 2
WScript.Echo st & " ""Synapse: RDS Licenses"" total=" & total & "|issued=" & issued & "|available=" & avail & " Licencas RDS: " & issued & "/" & total & " emitidas (disponiveis: " & avail & ")"
