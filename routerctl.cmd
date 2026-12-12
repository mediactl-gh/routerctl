@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set PYTHONDONTWRITEBYTECODE=1
python -X utf8 -u src\routerctl.py %*
exit /b %errorlevel%
