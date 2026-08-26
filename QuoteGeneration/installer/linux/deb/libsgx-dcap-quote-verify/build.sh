#!/usr/bin/env bash
#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -e

SCRIPT_DIR=$(dirname "$0")
ROOT_DIR="${SCRIPT_DIR}/../../../../"
LINUX_INSTALLER_DIR="${ROOT_DIR}/installer/linux"
LINUX_INSTALLER_COMMON_DIR="${LINUX_INSTALLER_DIR}/common"
LINUX_INSTALLER_COMMON_DCAP_QVL_DIR="${LINUX_INSTALLER_COMMON_DIR}/libsgx-dcap-quote-verify"

source ${LINUX_INSTALLER_COMMON_DCAP_QVL_DIR}/installConfig
DEB_FOLDER=${DCAP_QVL_PACKAGE_NAME}-${DCAP_QVL_VERSION}

DCAP_VERSION=$(awk '/STRFILEVER/ {print $3}' ${ROOT_DIR}/common/inc/internal/se_version.h|sed 's/^\"\(.*\)\"$/\1/')
if [[ -z "${MIN_URTS_VER}" || -z "${MIN_LIBSGX_HEADERS_VER}" ]]; then
    MIN_SGX_SDK_DEFINITIONS_VER=$(awk '$2 == "MIN_SGX_SDK_DEFINITIONS_VERSION" {print $3}' ${ROOT_DIR}/common/inc/internal/se_version.h|sed 's/^"\(.*\)"$/\1/')
    [[ -n "${MIN_SGX_SDK_DEFINITIONS_VER}" ]] || { echo "ERROR: Failed to read MIN_SGX_SDK_DEFINITIONS_VERSION from se_version.h" >&2; exit 1; }
    MIN_URTS_VER=${MIN_URTS_VER:-${MIN_SGX_SDK_DEFINITIONS_VER}}
    MIN_LIBSGX_HEADERS_VER=${MIN_LIBSGX_HEADERS_VER:-${MIN_SGX_SDK_DEFINITIONS_VER}}
fi
DEB_BUILD_FOLDER=${DCAP_QVL_PACKAGE_NAME}-${DCAP_VERSION}

main() {
    pre_build
    create_upstream_tarball
    unpack_upstream_tarball
    generate_install
    generate_copyright
    update_version
    rename_tarball
    build_deb_package
    post_build
}

pre_build() {
    rm -fR ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
    cp -fR ${SCRIPT_DIR}/${DEB_FOLDER} ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
}

post_build() {
    rm -fR ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
}

create_upstream_tarball() {
    ${LINUX_INSTALLER_COMMON_DCAP_QVL_DIR}/createTarball.sh
    cp ${LINUX_INSTALLER_COMMON_DCAP_QVL_DIR}/output/${TARBALL_NAME} ${SCRIPT_DIR}
}

unpack_upstream_tarball() {
    pushd ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
    cp ../${TARBALL_NAME} .
    tar xvf ${TARBALL_NAME}
    rm -f ${TARBALL_NAME}
    popd
}

generate_install() {
    echo "debian/tmp/${DCAP_QVL_PACKAGE_NAME}/* ." > ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}/debian/${DCAP_QVL_PACKAGE_NAME}.install
    echo "debian/tmp/${DCAP_QVL_DEV_PACKAGE_NAME}/* ." > ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}/debian/${DCAP_QVL_DEV_PACKAGE_NAME}.install
}

generate_copyright() {
    pushd ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
    rm -f debian/copyright
    find package/licenses/ -type f -print0 | xargs -0 -n1 cat >> debian/copyright
    popd
}

get_os_code() {
    OS_CODE=$(lsb_release -cs 2> /dev/null)
    if [ -z ${OS_CODE} ]; then
        OS_CODE=$(grep "VERSION_CODENAME" /etc/os-release 2> /dev/null | cut -d= -f2)
    fi
    echo ${OS_CODE}
}

update_version() {
    pushd ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
    INS_VERSION=$(echo $(dpkg-parsechangelog |grep "Version" | cut -d: -f2))
    INS_DATE=$(dpkg-parsechangelog | awk '/^Date:/ {print substr($0, index($0,$2)) ; exit}')
    DEB_VERSION=$(echo $INS_VERSION | cut -d- -f2)

    FULL_VERSION=${DCAP_VERSION}-$(get_os_code)${DEB_VERSION}

    sed -i "0,/${INS_VERSION}/s//${FULL_VERSION}/" debian/changelog
    sed -i "0,/${INS_DATE}/s//$(LC_ALL=C date -u +"%a, %d %b %Y %H:%M:%S +0000")/" debian/changelog
    sed -i "s/@dep_version@/${FULL_VERSION}/g;s/@dep_urts_ver@/${MIN_URTS_VER}/g;s/@dep_libsgx_headers_ver@/${MIN_LIBSGX_HEADERS_VER}/g" debian/control
    popd
}

rename_tarball() {
    TARBALL_NAME_NEW_VERSION=$(echo ${TARBALL_NAME} | sed "s/${DCAP_QVL_VERSION}/${DCAP_VERSION}/")
    mv ${SCRIPT_DIR}/${TARBALL_NAME} ${SCRIPT_DIR}/${TARBALL_NAME_NEW_VERSION}
}

build_deb_package() {
    pushd ${SCRIPT_DIR}/${DEB_BUILD_FOLDER}
    SOURCE_DATE_EPOCH="$(date +%s)" dpkg-buildpackage -us -uc
    popd
}

main $@
