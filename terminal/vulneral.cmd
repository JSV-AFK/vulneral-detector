@echo off
rem Vulneral Detector en la terminal de Windows. Solo necesita Python 3.9 o superior.
set "PYTHONPATH=%~dp0."
where py >nul 2>nul && (py -3 -m detector.cli %*) || (python -m detector.cli %*)
