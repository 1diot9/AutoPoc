@echo off
REM Merge a contributor kb zip into repo-root autopoc-kb-completed.zip
REM Examples:
REM   scripts\kb\merge-kb.cmd my-export.zip
REM   scripts\kb\merge-kb.cmd my-export.zip --dry-run
setlocal EnableExtensions
python "%~dp0merge_kb.py" %*
exit /b %ERRORLEVEL%
