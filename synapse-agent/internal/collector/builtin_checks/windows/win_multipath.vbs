' Synapse Builtin Check: Windows MPIO Multipath
Option Explicit
Dim wmi, paths, cnt
On Error Resume Next
Set wmi = GetObject("winmgmts:\\.\root\wmi")
If Err.Number <> 0 Then WScript.Quit 0
Set paths = wmi.ExecQuery("SELECT * FROM MPIO_DISK_INFO")
If Err.Number <> 0 Then WScript.Quit 0
cnt = 0
Dim p
For Each p In paths
  cnt = cnt + 1
Next
If cnt = 0 Then WScript.Quit 0
WScript.Echo "0 ""Synapse: Windows Multipath"" mpio_disks=" & cnt & " Discos MPIO Multipath ativos: " & cnt
