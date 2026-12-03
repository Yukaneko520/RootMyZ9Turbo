@echo off
REM Build wacom-native for all three PD2352 kernels, then publish into the app.
REM Usage: build.cmd   (run inside wacom-native\)
setlocal enabledelayedexpansion
set NDK=H:\Android\Sdk\ndk\29.0.14206865\toolchains\llvm\prebuilt\windows-x86_64\bin
set ASSETS=..\TimerZ9Turbo-src\app\src\main\assets
set SRC=main.c util.c uaf.c trace.c cred.c ksu.c ksuload.c vr.c selinux.c
set CFLAGS=-O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. -Wall -Wextra -Werror
set LDFLAGS=-Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro

if not exist "%NDK%\aarch64-linux-android35-clang.cmd" (
  echo NDK clang not found at %NDK%
  exit /b 1
)

call :build 6.1.145 wacom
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
REM Both headers are per profile.  Every one of the 273 KO import addresses
REM differs between 6.1.145 and 6.1.124/6.1.57, so compiling the other profiles
REM against the 6.1.145 table would bind each import to the wrong address and
REM the kernel would refuse the module (or panic).
copy /y target-%1.h target.h >nul
copy /y ksu_syms_%1.h ksu_syms.h >nul
if not exist ksu_syms.h (
  echo missing ksu_syms_%1.h
  exit /b 1
)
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
