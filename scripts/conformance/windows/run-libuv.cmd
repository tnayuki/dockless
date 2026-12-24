@echo off
rem In the container, from run.py: libuv's tests at C:\c (C:\c as the working directory, as the tests
rem expect: they read test\fixtures and write their files there). "run-libuv.cmd list" lists the tests;
rem with no argument it runs those C:\c\tests.txt names, a line each, one uv_run_tests_a.exe a test (its
rem TAP line and output between the marks run.py reads: ##dockless begin NAME, ##dockless end NAME STATUS).
setlocal EnableDelayedExpansion
cd /d C:\c
if "%1"=="list" (
  bin\uv_run_tests_a.exe --list
  echo ##dockless done
  exit /b 0
)
for /f "usebackq tokens=1" %%t in ("C:\c\tests.txt") do (
  echo ##dockless begin %%t
  bin\uv_run_tests_a.exe %%t 2>&1
  echo ##dockless end %%t !errorlevel!
)
echo ##dockless done
