' Synapse Builtin Check: Windows Update Pending Patches (WUA COM)
Option Explicit
Dim sess, searcher, res, u, total, sec, st
On Error Resume Next
Set sess = CreateObject("Microsoft.Update.Session")
If Err.Number <> 0 Then WScript.Quit 0
Set searcher = sess.CreateUpdateSearcher()
searcher.Online = False
Set res = searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
If Err.Number <> 0 Then WScript.Quit 0
total = res.Updates.Count
sec = 0
For Each u In res.Updates
  If u.MsrcSeverity = "Critical" Or u.MsrcSeverity = "Important" Then sec = sec + 1
Next
st = 0
If total > 0 Then st = 1
If sec > 0 Then st = 2
WScript.Echo st & " ""Synapse: Windows Update WUA"" updates=" & total & ";1;15|important_updates=" & sec & ";1;1 Atualizacoes pendentes: " & total & " (criticas/importantes: " & sec & ")"
