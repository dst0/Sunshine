# Generate ${SDS_BINARY_DIR}/generated/sds_build_info.h from env/VERSION.txt/git metadata.
# Usable both via include() at configure time and via `cmake -P` at build time.
# Note: CMake regexes do not support `{m,n}` quantifiers, so length bounds are checked explicitly.

if(CMAKE_SCRIPT_MODE_FILE)
    cmake_minimum_required(VERSION 3.24)
endif()

# Validate and normalize a hexadecimal git commit hash into ${out_var}, or empty on invalid input.
function(_sds_validate_commit out_var raw_val)
    string(STRIP "${raw_val}" _val)
    string(TOLOWER "${_val}" _val)
    string(LENGTH "${_val}" _len)
    if(_val MATCHES "^[0-9a-f]+$" AND _len GREATER_EQUAL 7 AND _len LESS_EQUAL 64)
        set(${out_var} "${_val}" PARENT_SCOPE)
    else()
        set(${out_var} "" PARENT_SCOPE)
    endif()
endfunction()

# Validate a build version token (disallowing leading '-') into ${out_var}, or empty on invalid input.
function(_sds_validate_version out_var raw_val)
    string(STRIP "${raw_val}" _val)
    string(LENGTH "${_val}" _len)
    if(_val MATCHES "^[A-Za-z0-9.+_][A-Za-z0-9.+_-]*$" AND _len GREATER_EQUAL 1 AND _len LESS_EQUAL 64)
        set(${out_var} "${_val}" PARENT_SCOPE)
    else()
        set(${out_var} "" PARENT_SCOPE)
    endif()
endfunction()

if(DEFINED SDS_SOURCE_DIR AND NOT "${SDS_SOURCE_DIR}" STREQUAL "")
    set(_sds_source_dir "${SDS_SOURCE_DIR}")
elseif(DEFINED CMAKE_SOURCE_DIR AND NOT "${CMAKE_SOURCE_DIR}" STREQUAL "")
    set(_sds_source_dir "${CMAKE_SOURCE_DIR}")
else()
    get_filename_component(_sds_source_dir "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

if(DEFINED SDS_BINARY_DIR AND NOT "${SDS_BINARY_DIR}" STREQUAL "")
    set(_sds_binary_dir "${SDS_BINARY_DIR}")
elseif(DEFINED CMAKE_BINARY_DIR AND NOT "${CMAKE_BINARY_DIR}" STREQUAL "")
    set(_sds_binary_dir "${CMAKE_BINARY_DIR}")
else()
    message(FATAL_ERROR "generate_sds_build_info.cmake requires SDS_BINARY_DIR or CMAKE_BINARY_DIR")
endif()

if(DEFINED SDS_CONFIGURED_COMMIT)
    set(_sds_configured_commit "${SDS_CONFIGURED_COMMIT}")
else()
    set(_sds_configured_commit "")
endif()

if(DEFINED SDS_GITHUB_COMMIT)
    set(_sds_github_commit "${SDS_GITHUB_COMMIT}")
elseif(DEFINED GITHUB_COMMIT)
    set(_sds_github_commit "${GITHUB_COMMIT}")
else()
    set(_sds_github_commit "")
endif()

if(DEFINED SDS_CONFIGURED_VERSION)
    set(_sds_configured_version "${SDS_CONFIGURED_VERSION}")
else()
    set(_sds_configured_version "")
endif()

if(DEFINED SDS_PROJECT_VERSION)
    set(_sds_project_version "${SDS_PROJECT_VERSION}")
elseif(DEFINED PROJECT_VERSION)
    set(_sds_project_version "${PROJECT_VERSION}")
else()
    set(_sds_project_version "")
endif()

set(_sds_build_commit "")
if(DEFINED ENV{SDS_BUILD_COMMIT} AND NOT "$ENV{SDS_BUILD_COMMIT}" STREQUAL "")
    _sds_validate_commit(_sds_build_commit "$ENV{SDS_BUILD_COMMIT}")
endif()
if(_sds_build_commit STREQUAL "" AND DEFINED ENV{COMMIT} AND NOT "$ENV{COMMIT}" STREQUAL "")
    _sds_validate_commit(_sds_build_commit "$ENV{COMMIT}")
endif()
if(_sds_build_commit STREQUAL "" AND NOT "${_sds_configured_commit}" STREQUAL "")
    _sds_validate_commit(_sds_build_commit "${_sds_configured_commit}")
endif()
if(_sds_build_commit STREQUAL "" AND EXISTS "${_sds_source_dir}/.git")
    unset(_sds_git_executable)
    if(DEFINED GIT_EXECUTABLE AND NOT "${GIT_EXECUTABLE}" STREQUAL "")
        set(_sds_git_executable "${GIT_EXECUTABLE}")
    elseif(CMAKE_SCRIPT_MODE_FILE)
        find_program(_sds_git_executable NAMES git NO_CACHE)
    else()
        find_package(Git QUIET)
        if(DEFINED GIT_EXECUTABLE)
            set(_sds_git_executable "${GIT_EXECUTABLE}")
        endif()
    endif()
    if(_sds_git_executable)
        execute_process(
                COMMAND "${_sds_git_executable}" -c "safe.directory=${_sds_source_dir}" rev-parse HEAD
                WORKING_DIRECTORY "${_sds_source_dir}"
                OUTPUT_VARIABLE _sds_git_head
                RESULT_VARIABLE _sds_git_rc
                ERROR_QUIET
                OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if(_sds_git_rc EQUAL 0)
            _sds_validate_commit(_sds_build_commit "${_sds_git_head}")
        endif()
    endif()
endif()
if(_sds_build_commit STREQUAL "" AND NOT "${_sds_github_commit}" STREQUAL "")
    _sds_validate_commit(_sds_build_commit "${_sds_github_commit}")
endif()

set(_sds_build_version "")
if(DEFINED ENV{SDS_BUILD_VERSION} AND NOT "$ENV{SDS_BUILD_VERSION}" STREQUAL "")  # cmake-lint: disable=W0106
    _sds_validate_version(_sds_build_version "$ENV{SDS_BUILD_VERSION}")
endif()
if(_sds_build_version STREQUAL ""
        AND DEFINED ENV{BUILD_VERSION} AND NOT "$ENV{BUILD_VERSION}" STREQUAL "")  # cmake-lint: disable=W0106
    string(REGEX REPLACE "^v" "" _sds_env_build_version "$ENV{BUILD_VERSION}")  # cmake-lint: disable=W0106
    _sds_validate_version(_sds_build_version "${_sds_env_build_version}")
endif()
if(_sds_build_version STREQUAL "" AND NOT "${_sds_configured_version}" STREQUAL "")
    _sds_validate_version(_sds_build_version "${_sds_configured_version}")
endif()
if(_sds_build_version STREQUAL ""
        AND EXISTS "${_sds_source_dir}/VERSION.txt"
        AND NOT IS_DIRECTORY "${_sds_source_dir}/VERSION.txt")
    file(READ "${_sds_source_dir}/VERSION.txt" _sds_version_file LIMIT 128)
    _sds_validate_version(_sds_build_version "${_sds_version_file}")
endif()
if(_sds_build_version STREQUAL "" AND NOT "${_sds_project_version}" STREQUAL "")
    _sds_validate_version(_sds_build_version "${_sds_project_version}")
endif()

file(MAKE_DIRECTORY "${_sds_binary_dir}/generated")
string(CONCAT _sds_build_info_content
        "#pragma once\n"
        "#define SDS_BUILD_COMMIT \"@_sds_build_commit@\"\n"
        "#define SDS_BUILD_VERSION \"@_sds_build_version@\"\n")
file(CONFIGURE  # cmake-lint: disable=E1126
        OUTPUT "${_sds_binary_dir}/generated/sds_build_info.h"
        CONTENT "${_sds_build_info_content}"
        @ONLY)
