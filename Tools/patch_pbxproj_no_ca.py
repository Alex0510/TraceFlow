#!/usr/bin/env python3
"""Apply the No-CA (MitmCat) build changes to Trace.xcodeproj/project.pbxproj.

Idempotent: safe to re-run; already-applied changes are detected and skipped.
Changes, all scoped to the TraceVPN target:

1. Adds a "Build MitmCat Go Engine" PBXShellScriptBuildPhase as the first
   build phase. It compiles ThirdParty/MitmCatGo (package main at its root)
   with `go build -buildmode=c-archive` into
   $(BUILT_PRODUCTS_DIR)/libmitmcat_go.a for arm64 device/simulator.
   x86_64 simulator is rejected with an explicit error.
2. TraceVPN Debug/Release build settings:
   - SWIFT_OBJC_BRIDGING_HEADER = TraceVPN/TraceVPN-Bridging-Header.h
   - LIBRARY_SEARCH_PATHS += $(BUILT_PRODUCTS_DIR)
   - OTHER_LDFLAGS += -lmitmcat_go
   - OTHER_SWIFT_FLAGS += -DTRACE_NO_CA_ENGINE
   - ENABLE_USER_SCRIPT_SANDBOXING = NO (the Go toolchain, module cache and
     build cache live outside the script sandbox; without this the script
     phase cannot run `go` from a GUI Xcode build)
3. Adds TraceVPN-Bridging-Header.h to the TraceVPN synchronized group's
   membershipExceptions so Xcode does not also add it as a header build file;
   SWIFT_OBJC_BRIDGING_HEADER references it by path.

Usage: python3 Tools/patch_pbxproj_no_ca.py [--check]
  --check  report whether changes are present, without writing.

Not validated with Xcode on the machine where this was authored (Linux);
verify by opening Trace.xcodeproj and building the TraceVPN target.
See Docs/no-ca-mode.md.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PBXPROJ = ROOT / "Trace.xcodeproj" / "project.pbxproj"

PHASE_ID = "5FCA0CA12F02AE4600D3CD59"
PHASE_NAME = "Build MitmCat Go Engine"
TRACEVPN_TARGET_ID = "5FCEECD82F02AE4500D3CD59"
TRACEVPN_CONFIG_IDS = {
    "5FCEECE72F02AE4600D3CD59": "Debug",
    "5FCEECE82F02AE4600D3CD59": "Release",
}
TRACEVPN_EXCEPTIONS_ID = "5FCEECE52F02AE4600D3CD59"

SHELL_SCRIPT = r"""set -eu

# Build the embedded MitmCat Go engine (ThirdParty/MitmCatGo, package main at
# its root) as a c-archive for the TraceVPN extension. See Docs/no-ca-mode.md.
GO_DIR="${SRCROOT}/ThirdParty/MitmCatGo"
OUT="${BUILT_PRODUCTS_DIR}/libmitmcat_go.a"

if [ ! -d "${GO_DIR}" ]; then
  echo "error: ${GO_DIR} not found. Run: git submodule update --init --recursive" >&2
  exit 1
fi

# GUI Xcode builds get a minimal PATH; look in the usual Go install locations.
if ! command -v go >/dev/null 2>&1; then
  for dir in /opt/homebrew/bin /usr/local/bin /usr/local/go/bin; do
    if [ -x "${dir}/go" ]; then
      PATH="${dir}:${PATH}"
      break
    fi
  done
fi
if ! command -v go >/dev/null 2>&1; then
  echo "error: go toolchain not found in PATH. Install Go and make sure 'go' is on PATH for Xcode." >&2
  exit 1
fi

case " ${ARCHS} " in
  *" x86_64 "*)
    echo "error: x86_64 simulator is not supported by the MitmCat Go engine; build for arm64 (device or Apple Silicon simulator)." >&2
    exit 1
    ;;
esac

case "${PLATFORM_NAME}" in
  iphoneos)
    SDK="iphoneos"
    MIN_VERSION_FLAG="-miphoneos-version-min=${IPHONEOS_DEPLOYMENT_TARGET}"
    ;;
  iphonesimulator)
    SDK="iphonesimulator"
    MIN_VERSION_FLAG="-mios-simulator-version-min=${IPHONEOS_DEPLOYMENT_TARGET}"
    ;;
  *)
    echo "error: unsupported platform '${PLATFORM_NAME}' for the MitmCat Go engine." >&2
    exit 1
    ;;
esac

SDK_PATH="$(xcrun --sdk "${SDK}" --show-sdk-path)"
CLANG_PATH="$(xcrun --sdk "${SDK}" --find clang)"

mkdir -p "${BUILT_PRODUCTS_DIR}" "${DERIVED_FILE_DIR}/go-build-cache"

export GOOS="ios"
export GOARCH="arm64"
export CGO_ENABLED="1"
export CC="${CLANG_PATH} -arch arm64 -isysroot ${SDK_PATH} ${MIN_VERSION_FLAG}"
export CGO_CFLAGS="-arch arm64 -isysroot ${SDK_PATH} ${MIN_VERSION_FLAG}"
export CGO_LDFLAGS="-arch arm64 -isysroot ${SDK_PATH} ${MIN_VERSION_FLAG}"
export GOCACHE="${DERIVED_FILE_DIR}/go-build-cache"

cd "${GO_DIR}"
go build -trimpath -buildmode=c-archive -o "${OUT}" .
echo "Built ${OUT} for ${PLATFORM_NAME} arm64"
"""


def pbx_escape(script: str) -> str:
    return script.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def phase_object() -> str:
    return (
        f"\t\t{PHASE_ID} /* {PHASE_NAME} */ = {{\n"
        "\t\t\tisa = PBXShellScriptBuildPhase;\n"
        "\t\t\talwaysOutOfDate = 1;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        "\t\t\tfiles = (\n"
        "\t\t\t);\n"
        "\t\t\tinputFileListPaths = (\n"
        "\t\t\t);\n"
        "\t\t\tinputPaths = (\n"
        '\t\t\t\t"$(SRCROOT)/ThirdParty/MitmCatGo",\n'
        "\t\t\t);\n"
        f'\t\t\tname = "{PHASE_NAME}";\n'
        "\t\t\toutputFileListPaths = (\n"
        "\t\t\t);\n"
        "\t\t\toutputPaths = (\n"
        '\t\t\t\t"$(BUILT_PRODUCTS_DIR)/libmitmcat_go.a",\n'
        "\t\t\t);\n"
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t\tshellPath = /bin/sh;\n"
        f'\t\t\tshellScript = "{pbx_escape(SHELL_SCRIPT)}";\n'
        "\t\t};\n"
    )


def find_block(text: str, object_id: str) -> tuple[int, int]:
    """Return (start, end) offsets of the `{ ... };` block for object_id."""
    match = re.search(rf"\t\t{object_id} /\*.*?\*/ = \{{", text)
    if not match:
        raise SystemExit(f"object {object_id} not found in project.pbxproj")
    depth = 0
    i = match.end() - 1  # at '{'
    in_string = False
    escaped = False
    while i < len(text):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    if text[end : end + 1] == ";":
                        end += 1
                    return match.start(), end
        i += 1
    raise SystemExit(f"unterminated block for {object_id}")


def add_phase(text: str) -> tuple[str, bool]:
    changed = False
    if PHASE_ID not in text:
        marker = "/* End PBXShellScriptBuildPhase section */"
        assert text.count(marker) == 1
        text = text.replace(marker, phase_object() + marker)
        changed = True

    start, end = find_block(text, TRACEVPN_TARGET_ID)
    block = text[start:end]
    if PHASE_ID not in block:
        old = "\t\t\tbuildPhases = (\n"
        assert block.count(old) == 1
        block = block.replace(
            old, old + f"\t\t\t\t{PHASE_ID} /* {PHASE_NAME} */,\n"
        )
        text = text[:start] + block + text[end:]
        changed = True
    return text, changed


SETTINGS = [
    # (key, lines to insert, anchor line that must precede it in the block)
    (
        "ENABLE_USER_SCRIPT_SANDBOXING",
        "\t\t\t\tENABLE_USER_SCRIPT_SANDBOXING = NO;\n",
        None,  # inserted after DEVELOPMENT_TEAM / ENABLE_TESTABILITY below
    ),
    (
        "LIBRARY_SEARCH_PATHS",
        "\t\t\t\tLIBRARY_SEARCH_PATHS = (\n"
        '\t\t\t\t\t"$(inherited)",\n'
        '\t\t\t\t\t"$(BUILT_PRODUCTS_DIR)",\n'
        "\t\t\t\t);\n",
        None,
    ),
    (
        "OTHER_LDFLAGS",
        "\t\t\t\tOTHER_LDFLAGS = (\n"
        '\t\t\t\t\t"$(inherited)",\n'
        "\t\t\t\t\t\"-lmitmcat_go\",\n"
        "\t\t\t\t);\n",
        None,
    ),
    (
        "OTHER_SWIFT_FLAGS",
        "\t\t\t\tOTHER_SWIFT_FLAGS = (\n"
        '\t\t\t\t\t"$(inherited)",\n'
        '\t\t\t\t\t"-DTRACE_NO_CA_ENGINE",\n'
        "\t\t\t\t);\n",
        None,
    ),
    (
        "SWIFT_OBJC_BRIDGING_HEADER",
        '\t\t\t\tSWIFT_OBJC_BRIDGING_HEADER = "TraceVPN/TraceVPN-Bridging-Header.h";\n',
        None,
    ),
]


def insert_setting(block: str, key: str, lines: str) -> tuple[str, bool]:
    if re.search(rf"^\t\t\t\t{key} =", block, re.MULTILINE):
        return block, False
    # Insert in alphabetical position among the existing buildSettings keys.
    key_lines = list(
        re.finditer(r"^\t\t\t\t([A-Z_][A-Z0-9_]*) =", block, re.MULTILINE)
    )
    for match in key_lines:
        if match.group(1) > key:
            return block[: match.start()] + lines + block[match.start() :], True
    # Fallback: before the closing of buildSettings.
    marker = "\t\t\t};\n\t\t\tname ="
    assert marker in block
    return block.replace(marker, lines + marker), True


def add_settings(text: str) -> tuple[str, bool]:
    changed = False
    for config_id in TRACEVPN_CONFIG_IDS:
        start, end = find_block(text, config_id)
        block = text[start:end]
        for key, lines, _ in SETTINGS:
            block, did = insert_setting(block, key, lines)
            changed = changed or did
        text = text[:start] + block + text[end:]
    return text, changed


def add_membership_exception(text: str) -> tuple[str, bool]:
    start, end = find_block(text, TRACEVPN_EXCEPTIONS_ID)
    block = text[start:end]
    if "TraceVPN-Bridging-Header.h" in block:
        return text, False
    old = "\t\t\t\tInfo.plist,\n"
    assert block.count(old) == 1
    block = block.replace(old, old + "\t\t\t\tTraceVPN-Bridging-Header.h,\n")
    return text[:start] + block + text[end:], True


def validate(text: str) -> None:
    # Balanced braces/parens outside strings and comments (rough structural check).
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.DOTALL)
    for open_ch, close_ch in [("{", "}"), ("(", ")")]:
        assert stripped.count(open_ch) == stripped.count(close_ch), (
            f"unbalanced {open_ch}{close_ch}: "
            f"{stripped.count(open_ch)} vs {stripped.count(close_ch)}"
        )
    # Every object definition ID is unique.
    defined = re.findall(r"^\t\t([0-9A-F]{24}) /\*", text, re.MULTILINE)
    duplicates = {i for i in defined if defined.count(i) > 1}
    assert not duplicates, f"duplicate object IDs: {duplicates}"
    assert PHASE_ID in defined
    for needle in [
        "-lmitmcat_go",
        "-DTRACE_NO_CA_ENGINE",
        "TraceVPN/TraceVPN-Bridging-Header.h",
        "$(BUILT_PRODUCTS_DIR)/libmitmcat_go.a",
    ]:
        assert needle in text, f"missing {needle}"


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    original = PBXPROJ.read_text()
    text = original
    text, c1 = add_phase(text)
    text, c2 = add_settings(text)
    text, c3 = add_membership_exception(text)
    validate(text)
    if check_only:
        print("changes pending" if text != original else "already applied")
        return 0
    if text == original:
        print("project.pbxproj already up to date")
        return 0
    PBXPROJ.write_text(text)
    print(
        f"patched {PBXPROJ.relative_to(ROOT)} "
        f"(phase={c1}, settings={c2}, membershipException={c3})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
