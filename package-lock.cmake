# CPM Package Lock
# This file should be committed to version control

# The first argument of CPMDeclarePackage can be freely chosen and is used as argument in CPMGetPackage.
# The NAME argument should be package name that would also be used in a find_package call.
# Ideally, both are the same, which might not always be possible: https://github.com/cpm-cmake/CPM.cmake/issues/603
# This is needed to support CPM_USE_LOCAL_PACKAGES

# Renovate-bot will update the versions and hashes in this file when a new version of a dependency is released.
# The comments above each dependency are used by renovate to identify the dependencies and extract the version numbers.
# See https://github.com/LizardByte/.github/blob/master/renovate/cmake.json5 for the configuration of renovate.
#
# Expected dependency structure for new entries:
# - Start each block with the dependency name, for example `# Example dependency`.
# - Follow it with consecutive renovate metadata comments.
# - The first metadata line must start with `# renovate:` and include `datasource=` and `depName=`.
# - Optional metadata keys are `versioning=`, `extractVersion=`, and `registryUrl=`.
# - Optional metadata may stay on the `# renovate:` line or continue on the next consecutive `#` lines.
# - Keep metadata keys in this order: `datasource`, `depName`, `versioning`, `extractVersion`, `registryUrl`.
# - After metadata, declare the tracked value with `set(NAME_VERSION ...)` or `set(NAME_TAG ...)`.
# - For `git-refs`, add a `# ref=<branch>` line and `set(NAME_COMMIT ...)`. Renovate reads the URL from
#   the literal `GIT_REPOSITORY` in the following `CPMDeclarePackage(...)`.
# - If the dependency also tracks a SHA256, keep `set(NAME_SHA256 ...)` immediately after the
#   matching `NAME_VERSION` or `NAME_TAG` line with no unrelated lines between them.
# - Keep `CPMDeclarePackage(...)` below the tracked values.
#
# Example layout:
# - `# Example dependency`
# - `# renovate: datasource=github-tags depName=owner/repo`
# - `# versioning=regex:^v(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)$`
# - `set(EXAMPLE_TAG v1.2.3)`
# - `set(EXAMPLE_SHA256 <sha256>)`
# - `CPMDeclarePackage(...)`

set(PATCH_DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/patches")

# Boost
# renovate: datasource=github-release-attachments depName=boostorg/boost
# versioning=regex:^boost-(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?<prerelease>\.[A-Za-z0-9.-]+)?$
set(BOOST_TAG boost-1.92.0)
set(BOOST_SHA256 9bed76128d4e46755dbe818487788c6fceb6f72b378f4daa49b7e1e600d9088d)
string(REGEX REPLACE "^boost-" "" BOOST_VERSION "${BOOST_TAG}")
CPMDeclarePackage(Boost
        NAME Boost
        VERSION ${BOOST_VERSION}
        URL https://github.com/boostorg/boost/releases/download/${BOOST_TAG}/${BOOST_TAG}-cmake.tar.xz
        URL_HASH SHA256=${BOOST_SHA256}
        DOWNLOAD_ONLY YES
)

# Build-deps supplies the FFmpeg release tag and the NV codec and Vulkan header pins.
# renovate: datasource=github-releases depName=LizardByte/build-deps
set(BUILD_DEPS_TAG v2026.1207.15500)
set(BUILD_DEPS_COMMIT 476110880c95d0497636cfa123efccd65a053022)
CPMDeclarePackage(build_deps
        NAME build_deps
        GIT_REPOSITORY https://github.com/LizardByte/build-deps.git
        GIT_TAG ${BUILD_DEPS_COMMIT}
        DOWNLOAD_ONLY YES
)
# SHA-256 of each prebuilt FFmpeg archive in the BUILD_DEPS_TAG release, as name and hash pairs.
# Renovate does not update this list. Raise the tag, the commit and all hashes together, as docs/building.md describes.
set(BUILD_DEPS_FFMPEG_SHA256
        Alpine-aarch64-ffmpeg.tar.gz 5426fe5bd125ae675e523333de278f216821e2efc67f5bc7654b45c66dbe8bdb
        Alpine-x86_64-ffmpeg.tar.gz d4e8e44f1a517bc3fda6845e995ad3d4c92b21b60dbbab39061658c485903978
        Darwin-arm64-ffmpeg.tar.gz b0f936d78f0dc3b1436d1269d1d111a317d1998a7e037b86f86b4421d3b6d413
        Darwin-x86_64-ffmpeg.tar.gz eaea446013ab6e03ae5956589b51684f1273ae35ad927a07c7cbc84f59e07a57
        FreeBSD-amd64-ffmpeg.tar.gz ccaa02994177682cfdc4ebcf361958ab27b82ee9e69ec2c81756f26ab792b586
        Linux-aarch64-ffmpeg.tar.gz 6f2c48d43b4a8ab131eb04a6f76eacfc5c7f08ef3986db72e610b65d98ca0b74
        Linux-ppc64le-ffmpeg.tar.gz b4d741ce6dc5ce29d91192cf9d034e0d05def909073624d8ea21aa75671f96b2
        Linux-x86_64-ffmpeg.tar.gz 12fec0d8ef20dddf32cca2a6d5bd12abdfb1a5a0f0339c5ed138129496ceccb7
        Windows-AMD64-ffmpeg.tar.gz 9789bee7dbac5acb94b305dd35d43add4ba13ac4aaea42d5b30f708875b9bcb7
        Windows-ARM64-ffmpeg.tar.gz b9859f5ac039567eb640b83122325200434951b610e6e2aa4a8f9f4a9b6f0161)

# glad
# renovate: datasource=github-tags depName=Dav1dde/glad
set(GLAD_TAG v2.0.8)
set(GLAD_COMMIT 73db193f853e2ee079bf3ca8a64aa2eaf6459043)
CPMDeclarePackage(glad
        NAME glad
        GIT_REPOSITORY https://github.com/Dav1dde/glad.git
        GIT_TAG ${GLAD_COMMIT}
        DOWNLOAD_ONLY YES
)

# libdisplaydevice
# renovate: datasource=github-tags depName=LizardByte/libdisplaydevice
set(LIBDISPLAYDEVICE_TAG v2026.1008.124543)
set(LIBDISPLAYDEVICE_COMMIT a2afc0430d44223c25a2ebc598000f78b338aa52)
CPMDeclarePackage(libdisplaydevice
        NAME libdisplaydevice
        GIT_REPOSITORY https://github.com/LizardByte/libdisplaydevice.git
        GIT_TAG ${LIBDISPLAYDEVICE_COMMIT}
        GIT_CONFIG "submodule.active=:(exclude)third-party"
)

# libvirtualhid
# renovate: datasource=git-refs depName=LizardByte/libvirtualhid
# ref=master
set(LIBVIRTUALHID_COMMIT 140cb3de0a1f8980cfe24768f474ef4b47f8ae76)
CPMDeclarePackage(libvirtualhid
        NAME libvirtualhid
        GIT_REPOSITORY https://github.com/LizardByte/libvirtualhid.git
        GIT_TAG ${LIBVIRTUALHID_COMMIT}
        # Windows compiles a source file from this submodule.
        GIT_SUBMODULES third-party/lizardbyte-common
        GIT_SUBMODULES_RECURSE FALSE
)

# moonlight-common-c
# renovate: datasource=git-refs depName=dst0/moonlight-common-c
# ref=main
set(MOONLIGHT_COMMON_C_COMMIT ddc1afb45333d82cb680843ae01223d2aa8a8316)
CPMDeclarePackage(moonlight-common-c
        NAME moonlight-common-c
        GIT_REPOSITORY https://github.com/dst0/moonlight-common-c.git
        GIT_TAG ${MOONLIGHT_COMMON_C_COMMIT}
        GIT_SUBMODULES enet nanors
        DOWNLOAD_ONLY YES
)

# NVIDIA NVAPI
# renovate: datasource=git-refs depName=NVIDIA/nvapi
# ref=main
set(NVAPI_COMMIT 51e5aae4bc40c3ccd3fb7d4dfd94256e7bfc496e)
CPMDeclarePackage(nvapi
        NAME nvapi
        GIT_REPOSITORY https://github.com/NVIDIA/nvapi.git
        GIT_TAG ${NVAPI_COMMIT}
        DOWNLOAD_ONLY YES
)

# Plasma Wayland protocols
# renovate: datasource=github-tags depName=KDE/plasma-wayland-protocols
set(PLASMA_WAYLAND_PROTOCOLS_TAG v1.23.0)
set(PLASMA_WAYLAND_PROTOCOLS_COMMIT c5ac4db818f4a575a6ccfe0065b73ecfaba6e93e)
CPMDeclarePackage(plasma_wayland_protocols
        NAME plasma_wayland_protocols
        GIT_REPOSITORY https://github.com/KDE/plasma-wayland-protocols.git
        GIT_TAG ${PLASMA_WAYLAND_PROTOCOLS_COMMIT}
        DOWNLOAD_ONLY YES
)

# TPCircularBuffer
# renovate: datasource=git-refs depName=michaeltyson/TPCircularBuffer
# ref=master
set(TPCIRCULARBUFFER_COMMIT cc520397504bb72bc6df79ff03eb72988a6dc50d)
CPMDeclarePackage(tpcircularbuffer
        NAME tpcircularbuffer
        GIT_REPOSITORY https://github.com/michaeltyson/TPCircularBuffer.git
        GIT_TAG ${TPCIRCULARBUFFER_COMMIT}
        DOWNLOAD_ONLY YES
)

# System tray
# renovate: datasource=github-tags depName=LizardByte/tray
set(TRAY_TAG v2026.1117.200659)
set(TRAY_COMMIT c7b35bb6e3d32b5ce03ce9ef14c25cc178927b2e)
CPMDeclarePackage(tray
        NAME tray
        GIT_REPOSITORY https://github.com/LizardByte/tray.git
        GIT_TAG ${TRAY_COMMIT}
        GIT_CONFIG "submodule.active=:(exclude)third-party"
)

# ViGEmClient
# renovate: datasource=git-refs depName=LizardByte/Virtual-Gamepad-Emulation-Client
# ref=master
set(VIGEMCLIENT_COMMIT 8d71f6740ffff4671cdadbca255ce528e3cd3fef)
CPMDeclarePackage(vigemclient
        NAME vigemclient
        GIT_REPOSITORY https://github.com/LizardByte/Virtual-Gamepad-Emulation-Client.git
        GIT_TAG ${VIGEMCLIENT_COMMIT}
        DOWNLOAD_ONLY YES
)

# Wayland protocols
# renovate: datasource=git-refs depName=wayland/wayland-protocols
# ref=main
set(WAYLAND_PROTOCOLS_COMMIT 18c75ca1ac8eb1aaa5f9ef0bb0ceaf01bf4fec95)
CPMDeclarePackage(wayland_protocols
        NAME wayland_protocols
        GIT_REPOSITORY https://github.com/LizardByte-infrastructure/wayland-protocols.git
        GIT_TAG ${WAYLAND_PROTOCOLS_COMMIT}
        DOWNLOAD_ONLY YES
)

# wlroots protocols
# renovate: datasource=git-refs depName=wlroots/wlr-protocols
# ref=master
set(WLR_PROTOCOLS_COMMIT 1106a4a1c57562ddd438c547da4c0d6dc150d624)
CPMDeclarePackage(wlr_protocols
        NAME wlr_protocols
        GIT_REPOSITORY https://github.com/LizardByte-infrastructure/wlr-protocols.git
        GIT_TAG ${WLR_PROTOCOLS_COMMIT}
        DOWNLOAD_ONLY YES
)
