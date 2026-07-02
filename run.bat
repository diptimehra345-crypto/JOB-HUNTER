@echo off
cd /d "%~dp0"
javac JobHunterServer.java
if errorlevel 1 exit /b 1
echo Starting server on http://localhost:8080 ...
java JobHunterServer
