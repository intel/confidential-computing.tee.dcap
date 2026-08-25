echo

set TOPFOLDER="..\"
set DEBUGFILEFOLDER="..\x64\Debug\"
set RELEASEFILEFOLDER="..\x64\Release\"
set MPA_VERSION=
for /f "tokens=3" %%A in ('findstr /C:"#define STRFILEVER" "%~dp0..\..\..\QuoteGeneration\common\inc\internal\se_version.h"') do set MPA_VERSION=%%~A
if "%MPA_VERSION%"=="" (echo ERROR: Failed to read STRFILEVER from se_version.h & exit /b 1)
set PACKAGETNAME=MPA_UEFI_Components.%MPA_VERSION%
set pwd=%~dp0MPA_UEFI_Components

pushd "%~dp0"

if not exist "%pwd%\Header Files\" mkdir "%pwd%\Header Files"
if not exist "%pwd%\lib\native\Debug Support\" mkdir "%pwd%\lib\native\Debug Support"
if not exist "%pwd%\lib\native\Libraries\" mkdir "%pwd%\lib\native\Libraries"

copy /y "%TOPFOLDER%\include\MultiPackageDefs.h" "%pwd%\Header Files\MultiPackageDefs.h"
copy /y "%TOPFOLDER%\include\MPUefi.h" "%pwd%\Header Files\MPUefi.h"
copy /y "%TOPFOLDER%\include\c_wrapper\mp_uefi.h" "%pwd%\Header Files\mp_uefi.h"

copy /y "%DEBUGFILEFOLDER%\mp_uefi.lib" "%pwd%\lib\native\Debug Support\mp_uefi.lib"

copy /y "%RELEASEFILEFOLDER%\mp_uefi.lib" "%pwd%\lib\native\Libraries\mp_uefi.lib"

if exist %PACKAGETNAME%.nupkg del /Q %PACKAGETNAME%.nupkg

"nuget.exe" pack "%~dp0MPA_UEFI_Components\MPA_UEFI_Components.nuspec" -Version %MPA_VERSION%

popd
