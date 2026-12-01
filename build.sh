#!/bin/sh
# Build and test nginxlint with only a JDK (17 or newer). Output: nginxlint.jar
set -e
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"

rm -rf build
"${BIN}javac" --release 17 -encoding UTF-8 -d build/test src/nginxlint/*.java test/nginxlint/*.java
"${BIN}java" -ea -cp build/test nginxlint.Tests

"${BIN}javac" --release 17 -encoding UTF-8 -d build/classes src/nginxlint/*.java
"${BIN}jar" --create --file nginxlint.jar --main-class nginxlint.Main -C build/classes .
echo "built nginxlint.jar"
