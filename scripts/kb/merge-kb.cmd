@echo off
REM 将贡献者知识库 zip 合并进仓库根 autopoc-kb-completed.zip
REM 示例：
REM   scripts\kb\merge-kb.cmd my-export.zip
REM   scripts\kb\merge-kb.cmd my-export.zip --dry-run
setlocal EnableExtensions
python "%~dp0merge_kb.py" %*
exit /b %ERRORLEVEL%
