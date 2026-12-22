@echo off
REM Synapse Builtin Check: Windows Hardware RAID (StorCLI / MegaCLI)
where storcli64.exe >nul 2>&1
if %ERRORLEVEL%==0 (
  for /f %%i in ('storcli64.exe /call/vall show 2^>nul ^| findstr /i "Dgrd OfLn" ^| find /c /v ""') do set DEGR=%%i
  if "%DEGR%"=="" set DEGR=0
  if %DEGR% GTR 0 (
    echo 2 "Synapse: Windows Hardware RAID" degraded_vd=%DEGR%;1;1 RAID degradado ^(%DEGR% volume^(s^) com falha^)
  ) else (
    echo 0 "Synapse: Windows Hardware RAID" degraded_vd=0;1;1 RAID saudavel ^(StorCLI^)
  )
)
