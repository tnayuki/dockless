@echo off
rem In the container, from run.py: Go's tests, each package's in its directory under C:\c\go\src. "run-go.cmd list"
rem lists them as PACKAGE.TEST (os_exec.TestEcho: os/exec's); with no argument it runs those C:\c\tests.txt names,
rem one test program a test, its output between the marks run.py reads: ##dockless begin NAME, ##dockless end NAME
rem STATUS. (-test.timeout: Go ends a test that hangs by itself, with its goroutines' stacks, before run.py does.)
setlocal EnableDelayedExpansion
if "%1"=="list" (
  for /r C:\c\go\src %%e in (*.test.exe) do (
    set p=%%~ne
    cd /d %%~dpe
    for /f "tokens=1" %%t in ('%%~nxe -test.list "Test|Example|Fuzz"') do echo !p:.test=!.%%t
  )
  echo ##dockless done
  exit /b 0
)
for /f "usebackq tokens=1,2 delims=." %%p in ("C:\c\tests.txt") do (
  set d=%%p
  cd /d C:\c\go\src\!d:_=\!
  echo ##dockless begin %%p.%%q
  %%p.test.exe -test.v -test.short -test.timeout=170s -test.run "^%%q$" <nul 2>&1
  echo ##dockless end %%p.%%q !errorlevel!
)
echo ##dockless done
