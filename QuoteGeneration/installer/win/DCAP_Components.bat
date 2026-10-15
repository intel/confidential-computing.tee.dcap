@REM
@REM Copyright(c) 2011-2026 Intel Corporation
@REM
@REM SPDX-License-Identifier: BSD-3-Clause
@REM

echo

set TOPFOLDER="..\..\..\"
set QGFOLDER="..\..\"
set QVFOLDER="%TOPFOLDER%\QuoteVerification"
set DEBUGFILEFOLDER="..\..\..\x64\Debug\"
set RELEASEFILEFOLDER="..\..\..\x64\Release\"
set DCAP_VERSION=
for /f "tokens=3" %%A in ('findstr /C:"#define STRFILEVER" "%~dp0..\..\common\inc\internal\se_version.h"') do set DCAP_VERSION=%%~A
if "%DCAP_VERSION%"=="" (echo ERROR: Failed to read STRFILEVER from se_version.h & exit /b 1)
set SGX_MIN_VER=
for /f "tokens=3" %%A in ('findstr /C:"#define MIN_SGX_SDK_DEFINITIONS_VERSION" "%~dp0..\..\common\inc\internal\se_version.h"') do set SGX_MIN_VER=%%~A
if "%SGX_MIN_VER%"=="" (echo ERROR: Failed to read MIN_SGX_SDK_DEFINITIONS_VERSION from se_version.h & exit /b 1)
set PACKAGETNAME=DCAP_Components.%DCAP_VERSION%
set pwd=%~dp0DCAP_Components

pushd "%~dp0"

if not exist "%pwd%\Header Files\" mkdir "%pwd%\Header Files"
if not exist "%pwd%\lib\native\Debug Support\" mkdir "%pwd%\lib\native\Debug Support"
if not exist "%pwd%\lib\native\Libraries\" mkdir "%pwd%\lib\native\Libraries"

copy /y "%QGFOLDER%\quote_wrapper\ql\inc\sgx_dcap_ql_wrapper.h" "%pwd%\Header Files\sgx_dcap_ql_wrapper.h" ^
 && copy /y "%QVFOLDER%\dcap_quoteverify\inc\sgx_dcap_quoteverify.h" "%pwd%\Header Files\sgx_dcap_quoteverify.h" ^
 && copy /y "%QVFOLDER%\dcap_quoteverify\inc\sgx_dcap_root_key_id.h" "%pwd%\Header Files\sgx_dcap_root_key_id.h" ^
 && copy /y "%QGFOLDER%\qpl\inc\sgx_default_quote_provider.h" "%pwd%\Header Files\sgx_default_quote_provider.h" ^
 || (popd & exit /b 1)

copy /y "%DEBUGFILEFOLDER%\sgx_dcap_ql.lib" "%pwd%\lib\native\Debug Support\sgx_dcap_ql.lib" ^
 && copy /y "%DEBUGFILEFOLDER%\sgx_dcap_quoteverify.lib" "%pwd%\lib\native\Debug Support\sgx_dcap_quoteverify.lib" ^
 && copy /y "%DEBUGFILEFOLDER%\dcap_quoteprov.lib" "%pwd%\lib\native\Debug Support\dcap_quoteprov.lib" ^
 || (popd & exit /b 1)

copy /y "%RELEASEFILEFOLDER%\sgx_dcap_ql.lib" "%pwd%\lib\native\Libraries\sgx_dcap_ql.lib" ^
 && copy /y "%RELEASEFILEFOLDER%\sgx_dcap_quoteverify.lib" "%pwd%\lib\native\Libraries\sgx_dcap_quoteverify.lib" ^
 && copy /y "%RELEASEFILEFOLDER%\dcap_quoteprov.lib" "%pwd%\lib\native\Libraries\dcap_quoteprov.lib" ^
 || (popd & exit /b 1)

if exist %PACKAGETNAME%.nupkg del /Q %PACKAGETNAME%.nupkg

setlocal enableextensions disabledelayedexpansion

set "NUSPECFILE=%~dp0DCAP_Components\DCAP_Components.nuspec"
set "NUSPECFILE_TMP=%~dp0DCAP_Components\DCAP_Components_tmp.nuspec"

REM ensure no stale temp file exists from a previous failed run
if exist "%NUSPECFILE_TMP%" del /Q "%NUSPECFILE_TMP%"

REM replace the SGX_MIN_VER_STRING placeholder in nuspec, writing to a temp file
powershell -NoProfile -Command "$c = Get-Content -LiteralPath $env:NUSPECFILE -Raw; if ($c -notlike '*SGX_MIN_VER_STRING*') { Write-Error 'SGX_MIN_VER_STRING placeholder not found in nuspec'; exit 1 }; $c = $c.Replace('SGX_MIN_VER_STRING', $env:SGX_MIN_VER); [System.IO.File]::WriteAllText($env:NUSPECFILE_TMP, $c, (New-Object System.Text.UTF8Encoding($true)))"
if errorlevel 1 (echo ERROR: Failed to substitute SGX_MIN_VER_STRING in "%NUSPECFILE%" & popd & exit /b 1)

REM build the package from the substituted temp file
"nuget.exe" pack "%NUSPECFILE_TMP%" -Version %DCAP_VERSION%
set NUGET_EXIT=%ERRORLEVEL%

REM remove the temp file
del /Q "%NUSPECFILE_TMP%"

popd

exit /b %NUGET_EXIT%
