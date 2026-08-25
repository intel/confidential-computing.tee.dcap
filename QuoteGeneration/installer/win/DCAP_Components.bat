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
set PACKAGETNAME=DCAP_Components.%DCAP_VERSION%
set pwd=%~dp0DCAP_Components

pushd "%~dp0"

if not exist "%pwd%\Header Files\" mkdir "%pwd%\Header Files"
if not exist "%pwd%\lib\native\Debug Support\" mkdir "%pwd%\lib\native\Debug Support"
if not exist "%pwd%\lib\native\Libraries\" mkdir "%pwd%\lib\native\Libraries"

copy /y "%QGFOLDER%\quote_wrapper\ql\inc\sgx_dcap_ql_wrapper.h" "%pwd%\Header Files\sgx_dcap_ql_wrapper.h"
copy /y "%QVFOLDER%\QvE\Include\sgx_qve_header.h" "%pwd%\Header Files\sgx_qve_header.h"
copy /y "%QVFOLDER%\dcap_quoteverify\inc\sgx_dcap_quoteverify.h" "%pwd%\Header Files\sgx_dcap_quoteverify.h"
copy /y "%QGFOLDER%\qpl\inc\sgx_default_quote_provider.h" "%pwd%\Header Files\sgx_default_quote_provider.h"


copy /y "%DEBUGFILEFOLDER%\sgx_dcap_ql.lib" "%pwd%\lib\native\Debug Support\sgx_dcap_ql.lib"
copy /y "%DEBUGFILEFOLDER%\sgx_dcap_quoteverify.lib" "%pwd%\lib\native\Debug Support\sgx_dcap_quoteverify.lib"
copy /y "%DEBUGFILEFOLDER%\dcap_quoteprov.lib" "%pwd%\lib\native\Debug Support\dcap_quoteprov.lib"

copy /y "%RELEASEFILEFOLDER%\sgx_dcap_ql.lib" "%pwd%\lib\native\Libraries\sgx_dcap_ql.lib"
copy /y "%RELEASEFILEFOLDER%\sgx_dcap_quoteverify.lib" "%pwd%\lib\native\Libraries\sgx_dcap_quoteverify.lib"
copy /y "%RELEASEFILEFOLDER%\dcap_quoteprov.lib" "%pwd%\lib\native\Libraries\dcap_quoteprov.lib"

if exist %PACKAGETNAME%.nupkg del /Q %PACKAGETNAME%.nupkg

"nuget.exe" pack "%~dp0DCAP_Components\DCAP_Components.nuspec" -Version %DCAP_VERSION%

popd
