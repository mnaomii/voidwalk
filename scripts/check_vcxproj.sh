#!/usr/bin/env bash
#
# check_vcxproj.sh - fail if .vs-project/voidwalk.vcxproj compiles a different set of
# src/ .cpp files than CMakeLists.txt.
#
# CI builds through CMake only, so a .cpp added to CMakeLists.txt but not to the
# vcxproj still passes CI and then fails to link in Visual Studio. Run from the repo
# root; prints the difference and exits 1 when the lists drift.

set -euo pipefail

readonly CMAKE=CMakeLists.txt
readonly VCXPROJ=.vs-project/voidwalk.vcxproj

cmakeSources() {
	grep -oE 'src/[A-Za-z0-9_/]+\.cpp' "$CMAKE" | sort -u
}

# '\134' is a backslash: the vcxproj writes paths as ..\src\foo.cpp.
vcxprojSources() {
	grep -oE 'ClCompile Include="[^"]+\.cpp"' "$VCXPROJ" | tr '\134' '/' |
		sed -e 's|^ClCompile Include="[.][.]/||' -e 's|"$||' | sort -u
}

if ! diff <(cmakeSources) <(vcxprojSources); then
	echo "check_vcxproj: '<' is only in $CMAKE, '>' is only in $VCXPROJ." >&2
	exit 1
fi
echo "check_vcxproj: $VCXPROJ matches $CMAKE ($(cmakeSources | wc -l) sources)."
