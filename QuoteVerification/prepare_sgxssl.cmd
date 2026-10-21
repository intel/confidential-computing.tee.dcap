Rem
Rem Copyright(c) 2011-2026 Intel Corporation
Rem
Rem SPDX-License-Identifier: BSD-3-Clause
Rem

setlocal enabledelayedexpansion

set PFM=%1
set CFG=%2

set top_dir=%~dp0
set sgxssl_dir=%top_dir%\sgxssl

set openssl_out_dir=%sgxssl_dir%\openssl_source
set openssl_ver_name=openssl-3.5.9
set sgxssl_github_archive=https://github.com/intel/intel-sgx-ssl/archive

set sgxssl_ver_name=3.5.9
set sgxssl_ver=%sgxssl_ver_name%
set build_script=%sgxssl_dir%\Windows\build_package.cmd

set server_url_path=https://www.openssl.org/source

set full_openssl_url=%server_url_path%/%openssl_ver_name%.tar.gz
set sgxssl_chksum=0923ca54adb5b6b68264be3c2e3b6fd963b1a52c629018ffbaa0f9bb6d0ff0f7
set openssl_chksum=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

if not exist %sgxssl_dir% (
	mkdir %sgxssl_dir%
)

REM Extracted SgxSSL sources must match the requested revision. Replace stale ones; this also
REM drops the per-configuration build stamps below, so every configuration is rebuilt.
set "sgxssl_src_stamp=%sgxssl_dir%\source_id.txt"
set "sgxssl_src_id="
if exist "%sgxssl_src_stamp%" set /p sgxssl_src_id=<"%sgxssl_src_stamp%"
if exist "%build_script%" if not "!sgxssl_src_id!"=="%sgxssl_ver_name%" (
	echo SgxSSL sources are not revision %sgxssl_ver_name%, replacing them.
	rmdir /s /q "%sgxssl_dir%"
	mkdir "%sgxssl_dir%"
)

if not exist %build_script% (
	call powershell -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;Invoke-WebRequest -URI %sgxssl_github_archive%/%sgxssl_ver_name%.zip -OutFile %sgxssl_dir%\%sgxssl_ver_name%.zip"
	call powershell -Command "$sgxsslfilehash = Get-FileHash %sgxssl_dir%\%sgxssl_ver_name%.zip; Write-Output $sgxsslfilehash.Hash | out-file -filepath %sgxssl_dir%\check_sum_sgxssl.txt -encoding ascii"
	findstr /i %sgxssl_chksum% %sgxssl_dir%\check_sum_sgxssl.txt>nul
	if !errorlevel! NEQ 0  (
        echo "File %sgxssl_dir%\%sgxssl_ver_name%.zip checksum failure"
        del /f /q %sgxssl_dir%\%sgxssl_ver_name%.zip
        exit /b 1
	)
	call powershell -Command "Expand-Archive -LiteralPath '%sgxssl_dir%\%sgxssl_ver_name%.zip' -DestinationPath %sgxssl_dir%"
    xcopy /y "%sgxssl_dir%\intel-sgx-ssl-%sgxssl_ver%" %sgxssl_dir% /e
	del /f /q %sgxssl_dir%\%sgxssl_ver_name%.zip
	rmdir /s /q %sgxssl_dir%\intel-sgx-ssl-%sgxssl_ver%
	>"%sgxssl_src_stamp%" echo(%sgxssl_ver_name%
)

if not exist %openssl_out_dir%\%openssl_ver_name%.tar.gz (
	call powershell -Command "Invoke-WebRequest -URI %full_openssl_url% -OutFile %openssl_out_dir%\%openssl_ver_name%.tar.gz"
)
call powershell -Command " $opensslfilehash = Get-FileHash %openssl_out_dir%\%openssl_ver_name%.tar.gz; Write-Output $opensslfilehash.Hash | out-file -filepath %sgxssl_dir%\check_sum_openssl.txt -encoding ascii"
findstr /i %openssl_chksum% %sgxssl_dir%\check_sum_openssl.txt>nul
if !errorlevel! NEQ 0  (
	echo "File %openssl_out_dir%\%openssl_ver_name%.tar.gz checksum failure"
	del /f /q %openssl_out_dir%\%openssl_ver_name%.tar.gz
	exit /b 1
)

REM OpenSSL __FILE__ strings embed the absolute build path into the enclave; drop them for reproducible builds.
REM This costs no diagnostics: SgxSSL's OpenSSL is linked only into enclaves (the QvE), and the only thing
REM dropped is the source file/line in OpenSSL's error queue (error codes, library and function names stay).
REM Nothing reads them: QVL formats errors with ERR_error_string_n, which carries no file/line, and the
REM enclave has no output channel. Debug gets the same setting, so Debug and Release OpenSSL do not differ.
REM CL is scoped to this script by the setlocal above.
set "sgxssl_extra_cl=/DOPENSSL_NO_FILENAMES"
set "CL=%sgxssl_extra_cl% %CL%"

REM Reuse a previous SgxSSL build only if it was built from the same inputs.
set "sgxssl_build_id=%sgxssl_ver_name% %openssl_ver_name% %sgxssl_extra_cl%"
set "sgxssl_stamp=%sgxssl_dir%\build_id_%PFM%_%CFG%.txt"
set "sgxssl_cached_id="
if exist "%sgxssl_dir%\Windows\package\lib\%PFM%\%CFG%\libsgx_tsgxssl.lib" (
	if exist "%sgxssl_stamp%" set /p sgxssl_cached_id=<"%sgxssl_stamp%"
)

if not "!sgxssl_cached_id!"=="!sgxssl_build_id!" (
	cd /d "%sgxssl_dir%\Windows"
	cmd /C (echo | call "%build_script%" %PFM%_%CFG% %openssl_ver_name% no-clean SIM)
	if !errorlevel! NEQ 0  (
		echo "Error calling %build_script% %PFM%_%CFG% %openssl_ver_name% no-clean SIM"
		exit /b 1
	)
    xcopy /E /H /I /y "%sgxssl_dir%\Windows\package" "%top_dir%\package"
	if !errorlevel! NEQ 0  (
		echo "Error copying the SgxSSL package to %top_dir%\package"
		exit /b 1
	)
	>"%sgxssl_stamp%" echo(!sgxssl_build_id!

	cd ..\
)

cd /d "%top_dir%"
exit /b 0
