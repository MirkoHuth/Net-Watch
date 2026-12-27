@echo off
rem Baut NetWatch.exe. Voraussetzung: Go ab 1.26 (https://go.dev/dl/). Kein C-Compiler und kein Internet noetig.
cd /d "%~dp0"
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
go test . || exit /b 1
go build -trimpath -ldflags "-s -w -H windowsgui" -o ..\NetWatch.exe . || exit /b 1
echo Done: NetWatch.exe
