@echo off
cd /d "%~dp0"
echo HramServers local sample, not a production VPN.
echo Open http://127.0.0.1:4183/  Login: demo-admin / fixture-password
python server.py --sample --port 4183 --db sample.sqlite3
pause
