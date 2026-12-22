# Synapse Builtin Check: Windows Scheduled Tasks Failures
if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { exit 0 }
try {
  $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' }
} catch { exit 0 }
if (-not $tasks) { exit 0 }
$total = 0; $failed = 0
foreach ($t in $tasks) {
  $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
  if ($info) {
    $total++
    if ($info.LastTaskResult -ne 0 -and $info.LastTaskResult -ne 267009 -and $info.LastTaskResult -ne 267011) { $failed++ }
  }
}
if ($total -eq 0) { exit 0 }
$st = if ($failed -gt 0) { 1 } else { 0 }
Write-Output "$st `"Synapse: Windows Scheduled Tasks`" tasks=$total|failed=$failed;1;3 Tarefas agendadas personalizadas: $total · Com erro: $failed"
