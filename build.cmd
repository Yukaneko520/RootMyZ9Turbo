@echo off
REM Build wacom-native for every supported kernel, then publish into the app.
REM Usage: build.cmd   (run inside wacom-native\)
setlocal enabledelayedexpansion
set NDK=H:\Android\Sdk\ndk\29.0.14206865\toolchains\llvm\prebuilt\windows-x86_64\bin
set ASSETS=..\TimerZ9Turbo-src\app\src\main\assets
set SRC=main.c util.c uaf.c trace.c cred.c ksu.c vr.c selinux.c
set CFLAGS=-O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. -Wall -Wextra -Werror
set LDFLAGS=-Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro

if not exist "%NDK%\aarch64-linux-android35-clang.cmd" (
  echo NDK clang not found at %NDK%
  exit /b 1
)

call :build 6.1.145 wacom
if errorlevel 1 exit /b 1
call :build 6.6.127 wacom-6.6.127
if errorlevel 1 exit /b 1
call :build 6.1.124 wacom-6.1.124
if errorlevel 1 exit /b 1
call :build 6.1.57 wacom-6.1.57
if errorlevel 1 exit /b 1

del target.h 2>nul
echo BUILD_OK
exit /b 0

:build
REM %1 = profile suffix, %2 = output name (also the app asset name)
REM
REM The target header is per kernel: symbols, struct offsets and the
REM scan_uhid_dev uhid_device size are build-specific.
copy /y target-%1.h target.h >nul
echo [build] %1 -^> %2
call "%NDK%\aarch64-linux-android35-clang.cmd" %CFLAGS% %SRC% -o %2 %LDFLAGS%
if errorlevel 1 (
  echo FAILED %1
  exit /b 1
)
if exist "%ASSETS%\" (
  copy /y %2 "%ASSETS%\%2" >nul
  if errorlevel 1 (
    echo cannot publish %2 to %ASSETS%
    exit /b 1
  )
)
exit /b 0
