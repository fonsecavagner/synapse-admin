' Synapse Builtin Check: Microsoft SQL Server Services via WMI
Option Explicit
Dim wmi, colSvc, svc, total, running, stopped, st
On Error Resume Next
Set wmi = GetObject("winmgmts:\\.\root\cimv2")
If Err.Number <> 0 Then WScript.Quit 0
Set colSvc = wmi.ExecQuery("SELECT Name, State, StartMode FROM Win32_Service WHERE Name = 'MSSQLSERVER' OR Name LIKE 'MSSQL$%'")
total = 0 : running = 0 : stopped = 0
For Each svc In colSvc
  total = total + 1
  If LCase(svc.State) = "running" Then
    running = running + 1
  ElseIf LCase(svc.StartMode) = "auto" Then
    stopped = stopped + 1
  End If
Next
If total = 0 Then WScript.Quit 0
st = 0
If stopped > 0 Then st = 2
WScript.Echo st & " ""Synapse: MSSQL Server"" instances=" & total & "|running=" & running & "|stopped_auto=" & stopped & ";1;1 Instancias MSSQL: " & running & "/" & total & " ativas (auto paradas: " & stopped & ")"
