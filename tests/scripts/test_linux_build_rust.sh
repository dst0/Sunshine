#!/bin/bash

## @file tests/scripts/test_linux_build_rust.sh
## @brief Exercise ensure_rust_toolchain from scripts/linux_build.sh with stubbed Rust and package tools.

# The variables set for the extracted function are read only inside it.
# shellcheck disable=SC2034

set -euo pipefail

scenario=${1:-ready}
project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
test_root=$(mktemp -d /tmp/sunshine-linux-build-rust.XXXXXX)
case "$test_root" in
  /tmp/sunshine-linux-build-rust.*) ;;
  *) exit 1 ;;
esac
trap 'rm -rf -- "$test_root"' EXIT HUP INT TERM

if [[ -d /cargo/bin ]]; then
  echo "skipping: /cargo/bin exists and ensure_rust_toolchain always searches it"
  exit 0
fi

fail() {
  echo "FAIL ($scenario): $*" >&2
  exit 1
}

bin="$test_root/bin"
export HOME="$test_root/home"
export TEST_ROOT="$test_root"
mkdir -p "$bin" "$HOME"
: > "$test_root/calls"

# Only these real tools are visible, so a Rust toolchain installed on the test machine cannot leak in.
for tool in awk cat chmod grep head mkdir mktemp rm sha256sum sort; do
  real=$(command -v "$tool") || fail "missing tool $tool"
  ln -s "$real" "$bin/$tool"
done
export PATH="$bin"

# Writes stub cargo and rustc reporting the given version into the given directory.
write_rust_stubs() {
  local dir=$1 version=$2
  mkdir -p "$dir"
  printf '#!/bin/sh\necho "cargo %s (stub)"\n' "$version" > "$dir/cargo"
  printf '#!/bin/sh\necho "rustc %s (stub)"\n' "$version" > "$dir/rustc"
  chmod +x "$dir/cargo" "$dir/rustc"
}

cat > "$bin/uname" <<'EOF'
#!/bin/sh
echo x86_64
EOF
chmod +x "$bin/uname"

# Pull the function and its pinned versions out of the real script without running the script.
rust_constants=$(awk '/^readonly (SDS_RUST_TOOLCHAIN_DEFAULT|RUSTUP_INIT_VERSION)=/' "$project_root/scripts/linux_build.sh")
rust_function=$(awk '
  /^function ensure_rust_toolchain\(\) \{/ { found = 1 }
  found { print }
  found && /^}/ { exit }
' "$project_root/scripts/linux_build.sh")
[[ -n "$rust_function" ]] || fail "ensure_rust_toolchain not found"
eval "$rust_constants"
eval "$rust_function"
[[ "$SDS_RUST_TOOLCHAIN_DEFAULT" =~ ^1\.[0-9]+\.[0-9]+$ ]] || fail "toolchain is not pinned: $SDS_RUST_TOOLCHAIN_DEFAULT"
[[ "$RUSTUP_INIT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "rustup-init is not pinned: $RUSTUP_INIT_VERSION"

# Variables ensure_rust_toolchain reads from the surrounding script.
readonly DISTRO_ARCH="arch"
readonly DISTRO_DEBIAN="debian"
readonly DISTRO_FEDORA="fedora"
readonly DISTRO_UBUNTU="ubuntu"
distro="$DISTRO_UBUNTU"
sudo_cmd="sudo"
package_update_command="record_call package-update"
package_install_command="install_distro_packages"

record_call() {
  echo "$*" >> "$test_root/calls"
}

install_distro_packages() {
  record_call "package-install $*"
  case " $* " in
    *" cargo "*) write_rust_stubs "$bin" 1.75.0 ;;
  esac
}

# Fake rustup-init: installs stub cargo/rustc for the requested toolchain under ~/.cargo/bin.
write_fake_rustup_init() {
  cat > "$test_root/rustup-init" <<'EOF'
#!/bin/bash
echo "rustup-init $*" >> "$TEST_ROOT/calls"
toolchain=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--default-toolchain" ]]; then
    toolchain=$2
    shift
  fi
  shift
done
mkdir -p "$HOME/.cargo/bin"
printf '#!/bin/sh\necho "cargo %s (stub)"\n' "$toolchain" > "$HOME/.cargo/bin/cargo"
printf '#!/bin/sh\necho "rustc %s (stub)"\n' "$toolchain" > "$HOME/.cargo/bin/rustc"
chmod +x "$HOME/.cargo/bin/cargo" "$HOME/.cargo/bin/rustc"
EOF
  cat > "$bin/curl" <<'EOF'
#!/bin/bash
echo "curl $*" >> "$TEST_ROOT/calls"
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then
    cat "$TEST_ROOT/rustup-init" > "$2"
    shift
  fi
  shift
done
EOF
  chmod +x "$bin/curl"
  cat > "$bin/apt-cache" <<'EOF'
#!/bin/sh
exit 100
EOF
  chmod +x "$bin/apt-cache"
}

# Run like linux_build.sh does (set -e), outside any checked context, so a failing step aborts the function.
run_ensure() {
  set +e
  (
    set -e
    ensure_rust_toolchain
  ) > "$test_root/output" 2>&1
  status=$?
  set -e
  output=$(cat "$test_root/output")
}

status=0
output=""
case "$scenario" in
  ready)
    write_rust_stubs "$bin" 1.85.0
    run_ensure
    [[ $status -eq 0 ]] || fail "expected success: $output"
    [[ ! -s "$test_root/calls" ]] || fail "installed something although Rust was ready: $(cat "$test_root/calls")"
    [[ "$output" == *"rustc 1.85.0"* ]] || fail "did not report the toolchain: $output"
    ;;
  rustup-default-quirk)
    # Ubuntu's packaged rustup installs the toolchain and sets the default, then exits non-zero.
    cat > "$bin/rustup" <<'EOF'
#!/bin/bash
echo "rustup $*" >> "$TEST_ROOT/calls"
if [[ "$1" == "toolchain" && "$2" == "install" ]]; then
  mkdir -p "$TEST_ROOT/bin"
  printf '#!/bin/sh\necho "cargo %s (stub)"\n' "$3" > "$TEST_ROOT/bin/cargo"
  printf '#!/bin/sh\necho "rustc %s (stub)"\n' "$3" > "$TEST_ROOT/bin/rustc"
  chmod +x "$TEST_ROOT/bin/cargo" "$TEST_ROOT/bin/rustc"
  echo "info: default toolchain set to '$3'"
  echo "error: rustup is not installed at '$HOME/.cargo'" >&2
  exit 1
fi
if [[ "$1" == "default" ]]; then
  echo "info: default toolchain set to '$2'"
  echo "error: rustup is not installed at '$HOME/.cargo'" >&2
  exit 1
fi
exit 2
EOF
    chmod +x "$bin/rustup"
    run_ensure
    [[ $status -eq 0 ]] || fail "expected success: $output"
    grep -qx "rustup toolchain install ${SDS_RUST_TOOLCHAIN_DEFAULT} --profile minimal" "$test_root/calls" ||
      fail "pinned toolchain not installed: $(cat "$test_root/calls")"
    [[ "$output" == *"rustc ${SDS_RUST_TOOLCHAIN_DEFAULT}"* ]] || fail "pinned toolchain not active: $output"
    ;;
  rustup-init | checksum-mismatch)
    # No rustup package and a distribution Rust older than 1.82, as on Ubuntu 22.04.
    write_fake_rustup_init
    fake_sha256=$(sha256sum "$test_root/rustup-init" | awk '{print $1}')
    if [[ "$scenario" == rustup-init ]]; then
      RUSTUP_INIT_SHA256_X86_64="$fake_sha256"
    else
      RUSTUP_INIT_SHA256_X86_64=$(printf '0%.0s' {1..64})
    fi
    RUSTUP_INIT_SHA256_AARCH64="unused"
    run_ensure
    grep -q "^package-install rustc cargo$" "$test_root/calls" || fail "distribution packages not tried first: $(cat "$test_root/calls")"
    grep -q "^curl .*https://static.rust-lang.org/rustup/archive/${RUSTUP_INIT_VERSION}/x86_64-unknown-linux-gnu/rustup-init" "$test_root/calls" ||
      fail "pinned rustup-init not downloaded: $(cat "$test_root/calls")"
    if [[ "$scenario" == rustup-init ]]; then
      [[ $status -eq 0 ]] || fail "expected success: $output"
      grep -q "^rustup-init -y --no-modify-path --profile minimal --default-toolchain ${SDS_RUST_TOOLCHAIN_DEFAULT}$" "$test_root/calls" ||
        fail "rustup-init not run with the pinned toolchain: $(cat "$test_root/calls")"
      [[ "$output" == *"rustc ${SDS_RUST_TOOLCHAIN_DEFAULT}"* ]] || fail "HOME/.cargo/bin toolchain not active: $output"
    else
      [[ $status -ne 0 ]] || fail "expected failure on checksum mismatch: $output"
      [[ "$output" == *"rustup-init checksum mismatch"* ]] || fail "mismatch not reported: $output"
      ! grep -q "^rustup-init " "$test_root/calls" || fail "ran rustup-init despite the checksum mismatch"
    fi
    ;;
  no-auto-install)
    export SDS_AUTO_INSTALL_DEPS=0
    run_ensure
    [[ $status -ne 0 ]] || fail "expected failure without Rust: $output"
    [[ "$output" == *"SDS_AUTO_INSTALL_DEPS=0"* ]] || fail "reason not reported: $output"
    [[ ! -s "$test_root/calls" ]] || fail "installed something with SDS_AUTO_INSTALL_DEPS=0"
    ;;
  shadows-system-rust)
    # /usr/bin-equivalent appears before ~/.cargo/bin in PATH; refresh_rust_env must reorder ~/.cargo/bin first.
    write_rust_stubs "$bin" 1.75.0
    write_rust_stubs "$HOME/.cargo/bin" 1.85.0
    export PATH="$bin:$HOME/.cargo/bin"
    run_ensure
    [[ $status -eq 0 ]] || fail "expected success when ~/.cargo/bin has newer Rust: $output"
    [[ ! -s "$test_root/calls" ]] || fail "installed something although ~/.cargo/bin was ready: $(cat "$test_root/calls")"
    [[ "$output" == *"rustc 1.85.0"* ]] || fail "did not reorder ~/.cargo/bin ahead of system PATH: $output"
    ;;
  *)
    fail "unknown scenario"
    ;;
esac

echo "PASS ($scenario)"
