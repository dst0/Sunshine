# Checks that cmake/dependencies/ffmpeg.cmake accepts only prebuilt FFmpeg archives with their pinned SHA-256.
#
# Usage on Linux or macOS: cmake -P tests/scripts/test_ffmpeg_archive_hash.cmake
#
# Each case configures a small project that includes the real package-lock.cmake and ffmpeg.cmake. The archives are tiny
# local files behind file:// URLs, so the test needs neither the network nor a compiler.
cmake_minimum_required(VERSION 3.24)

get_filename_component(PROJECT_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
string(RANDOM LENGTH 12 RANDOM_SUFFIX)
if(DEFINED ENV{TMPDIR})
    file(TO_CMAKE_PATH "$ENV{TMPDIR}" TEMP_ROOT)
else()
    set(TEMP_ROOT "/tmp")
endif()
set(WORK_DIR "${TEMP_ROOT}/sunshine-ffmpeg-hash-${RANDOM_SUFFIX}")
file(MAKE_DIRECTORY "${WORK_DIR}/project")

# The platform variables are cleared so that configuring needs no host libraries such as libva.
file(WRITE "${WORK_DIR}/project/CMakeLists.txt" [=[
cmake_minimum_required(VERSION 3.24)
project(ffmpeg_archive_hash_test LANGUAGES NONE)
function(CPMDeclarePackage)
endfunction()
include("${TEST_PROJECT_ROOT}/package-lock.cmake")
if(DEFINED TEST_PINS)
    set(BUILD_DEPS_FFMPEG_SHA256 "${TEST_PINS}")
endif()
foreach(variable APPLE FREEBSD UNIX WIN32)
    set(${variable} FALSE)
endforeach()
set(CMAKE_SYSTEM_NAME TestOS)
set(CMAKE_SYSTEM_PROCESSOR testcpu)
include("${TEST_PROJECT_ROOT}/cmake/dependencies/ffmpeg.cmake")
file(WRITE "${CMAKE_BINARY_DIR}/pins.txt" "${BUILD_DEPS_FFMPEG_SHA256}")
]=])

set(ARCHIVE_NAME "TestOS-testcpu-ffmpeg.tar.gz")
file(STRINGS "${PROJECT_ROOT}/package-lock.cmake" TAG_LINE REGEX "^set\\(BUILD_DEPS_TAG ")
string(REGEX REPLACE "^set\\(BUILD_DEPS_TAG (.*)\\)$" "\\1" BUILD_DEPS_TAG "${TAG_LINE}")

# Stops the test with the case name and the output of the last configure.
function(fail)
    message(FATAL_ERROR "FAIL (${case}): ${ARGN}\nThe files are kept in ${WORK_DIR}\nLast output:\n${output}")
endfunction()

# Creates a release directory with one archive whose codec library has the given content.
function(make_release name content)
    set(release_dir "${WORK_DIR}/${name}")
    file(WRITE "${release_dir}/ffmpeg/lib/libavcodec.a" "${content}")
    # An old time in the archive shows whether extraction refreshes it.
    execute_process(
        COMMAND touch -t 200001010000 "${release_dir}/ffmpeg/lib/libavcodec.a"
        COMMAND_ERROR_IS_FATAL ANY
    )
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar czf "${ARCHIVE_NAME}" ffmpeg
        WORKING_DIRECTORY "${release_dir}"
        COMMAND_ERROR_IS_FATAL ANY
    )
    file(SHA256 "${release_dir}/${ARCHIVE_NAME}" digest)
    set(${name}_sha256 "${digest}" PARENT_SCOPE)
endfunction()

# Starts a case with an empty build directory.
macro(START_CASE name)
    set(case "${name}")
    set(output "")
    set(BUILD_DIR "${WORK_DIR}/build-${name}")
    set(VERSION_DIR "${BUILD_DIR}/_deps/ffmpeg-${BUILD_DEPS_TAG}")
    set(CODEC "${VERSION_DIR}/ffmpeg/lib/libavcodec.a")
    message(STATUS "${case}")
endmacro()

# Configures the project with archives from the given release directory and leaves the result in status and output.
function(configure release)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -S "${WORK_DIR}/project" -B "${BUILD_DIR}"
            "-DTEST_PROJECT_ROOT=${PROJECT_ROOT}" "-DFFMPEG_RELEASE_URL=file://${WORK_DIR}/${release}" ${ARGN}
        RESULT_VARIABLE status
        OUTPUT_VARIABLE output
        ERROR_VARIABLE output
    )
    string(REGEX REPLACE "[ \n]+" " " output "${output}")
    set(status "${status}" PARENT_SCOPE)
    set(output "${output}" PARENT_SCOPE)
endfunction()

# Expects a finished configure and an extracted codec library with the given content.
function(expect_success expected_content)
    if(NOT status EQUAL 0)
        fail("configure failed")
    endif()
    set(content "")
    if(EXISTS "${CODEC}")
        file(READ "${CODEC}" content)
    endif()
    if(NOT content STREQUAL "${expected_content}")
        fail("expected the codec library '${expected_content}', found '${content}'")
    endif()
endfunction()

# Expects a failed configure that names every given text and extracts nothing.
function(expect_refusal)
    if(status EQUAL 0)
        fail("configure accepted the archive")
    endif()
    foreach(text IN LISTS ARGN)
        string(FIND "${output}" "${text}" position)
        if(position EQUAL -1)
            fail("the output does not contain '${text}'")
        endif()
    endforeach()
    if(EXISTS "${CODEC}")
        fail("the refused archive was extracted")
    endif()
endfunction()

make_release(reviewed "reviewed")
make_release(changed "changed")
set(PINS "-DTEST_PINS=${ARCHIVE_NAME}\;${reviewed_sha256}")

START_CASE(every-supported-archive-is-pinned)
configure(reviewed "-DFFMPEG_PREPARED_BINARIES=${WORK_DIR}/own")
if(NOT status EQUAL 0)
    fail("configure failed")
endif()
file(READ "${BUILD_DIR}/pins.txt" LOCK_PINS)
set(PINNED_ARCHIVES "")
while(LOCK_PINS)
    list(POP_FRONT LOCK_PINS name digest)
    if(NOT digest MATCHES "^[0-9a-f]+$")
        fail("${name} has the malformed SHA-256 '${digest}'")
    endif()
    string(LENGTH "${digest}" digest_length)
    if(NOT digest_length EQUAL 64)
        fail("${name} has a SHA-256 of ${digest_length} characters")
    endif()
    list(APPEND PINNED_ARCHIVES "${name}")
endwhile()
set(SUPPORTED_ARCHIVES
    Alpine-aarch64 Alpine-x86_64 Darwin-arm64 Darwin-x86_64 FreeBSD-amd64
    Linux-aarch64 Linux-ppc64le Linux-x86_64 Windows-AMD64 Windows-ARM64)
list(TRANSFORM SUPPORTED_ARCHIVES APPEND "-ffmpeg.tar.gz")
if(NOT PINNED_ARCHIVES STREQUAL SUPPORTED_ARCHIVES)
    fail("expected pins for ${SUPPORTED_ARCHIVES}, found ${PINNED_ARCHIVES}")
endif()

START_CASE(download-with-pinned-hash)
configure(reviewed "${PINS}")
expect_success("reviewed")
# The verified tree is reused without the archive or the release.
file(REMOVE "${VERSION_DIR}/${ARCHIVE_NAME}")
configure(missing "${PINS}")
expect_success("reviewed")

START_CASE(download-with-wrong-hash)
configure(changed "${PINS}")
expect_refusal("SHA-256" "${reviewed_sha256}" "${changed_sha256}" "${ARCHIVE_NAME}")
# The refused file must not enter through the cache on the next configure.
configure(changed "${PINS}")
expect_refusal("SHA-256" "${reviewed_sha256}" "${changed_sha256}")

START_CASE(cached-archive-with-pinned-hash)
file(COPY "${WORK_DIR}/reviewed/${ARCHIVE_NAME}" DESTINATION "${VERSION_DIR}")
configure(missing "${PINS}")
expect_success("reviewed")

START_CASE(cached-archive-with-wrong-hash)
file(COPY "${WORK_DIR}/changed/${ARCHIVE_NAME}" DESTINATION "${VERSION_DIR}")
configure(reviewed "${PINS}")
expect_refusal("SHA-256" "${reviewed_sha256}" "${changed_sha256}" "${VERSION_DIR}/${ARCHIVE_NAME}")

START_CASE(failed-download)
configure(missing "${PINS}")
expect_refusal("Failed to download")
if(EXISTS "${VERSION_DIR}/${ARCHIVE_NAME}")
    fail("the failed download left an archive in the cache")
endif()
configure(reviewed "${PINS}")
expect_success("reviewed")

START_CASE(unpinned-archive)
configure(reviewed)
expect_refusal("No SHA-256 is pinned for ${ARCHIVE_NAME}" "FFMPEG_PREPARED_BINARIES")
if(EXISTS "${VERSION_DIR}/${ARCHIVE_NAME}")
    fail("an archive without a pin was downloaded")
endif()

START_CASE(malformed-pin)
foreach(pin "" "${ARCHIVE_NAME}" "${ARCHIVE_NAME}\;12fec0d8" "${ARCHIVE_NAME}\;Linux-x86_64-ffmpeg.tar.gz")
    configure(reviewed "-DTEST_PINS=${pin}")
    expect_refusal("No SHA-256 is pinned for ${ARCHIVE_NAME}")
endforeach()

START_CASE(extracted-tree-without-verified-archive)
file(COPY "${WORK_DIR}/changed/ffmpeg" DESTINATION "${VERSION_DIR}")
set(COPIED_HEADER "${BUILD_DIR}/_deps/ffmpeg-system-includes/old.h")
file(WRITE "${COPIED_HEADER}" "")
configure(reviewed "${PINS}")
expect_success("reviewed")
if(EXISTS "${COPIED_HEADER}")
    fail("a header copied from the unverified tree is still used")
endif()
# The build compares times, so a replaced library must be newer than what was linked with the old one.
file(TIMESTAMP "${CODEC}" CODEC_YEAR "%Y")
if(CODEC_YEAR EQUAL 2000)
    fail("the extracted library kept the time from the archive")
endif()

START_CASE(changed-pin-replaces-extracted-tree)
configure(changed "-DTEST_PINS=${ARCHIVE_NAME}\;${changed_sha256}")
expect_success("changed")
file(REMOVE "${VERSION_DIR}/${ARCHIVE_NAME}")
configure(reviewed "${PINS}")
expect_success("reviewed")

START_CASE(own-binaries-need-no-pin)
set(CODEC "${WORK_DIR}/changed/ffmpeg/lib/libavcodec.a")
configure(missing "-DFFMPEG_PREPARED_BINARIES=${WORK_DIR}/changed/ffmpeg")
expect_success("changed")

file(REMOVE_RECURSE "${WORK_DIR}")
message(STATUS "All FFmpeg archive checks passed")
