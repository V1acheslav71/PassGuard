@echo off
setlocal
call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" || exit /b 1
.venv\Scripts\python native\tables.py || exit /b 1
cl /nologo /LD /O2 /MT /std:c11 native\core.c /Fe:assets\pgcore.dll /link /DYNAMICBASE /NXCOMPAT
