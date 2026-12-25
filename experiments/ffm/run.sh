#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
J=$(/usr/libexec/java_home -v 25)
L=$(brew --prefix lz4)
D=$PWD/target/ffm
mkdir -p "$D"
fetch() {
  local path=$1
  if [[ ! -s "$D/${path##*/}" ]]; then
    curl -fsSL "https://repo.maven.apache.org/maven2/$path" -o "$D/${path##*/}"
  fi
}
for a in jmh-core jmh-generator-annprocess; do
  fetch "org/openjdk/jmh/$a/1.37/$a-1.37.jar"
done
fetch net/sf/jopt-simple/jopt-simple/5.0.4/jopt-simple-5.0.4.jar
fetch org/apache/commons/commons-math3/3.6.1/commons-math3-3.6.1.jar
clang -O3 -dynamiclib -I"$J/include" -I"$J/include/darwin" -I"$L/include" \
  src/jni/net_jpountz_lz4_LZ4JNI.c "$L/lib/liblz4.a" -o "$D/liblz4-java.dylib"
"$J/bin/javac" -proc:full -cp "$D/*" -d "$D" src/java/net/jpountz/{util/Native,lz4/LZ4JNI}.java experiments/ffm/*.java
"$J/bin/java" --enable-native-access=ALL-UNNAMED -Djava.library.path="$D" -cp "$D:$D/*" \
  org.openjdk.jmh.Main LZ4Bench -f 1 -wi 2 -i 3 -w 200ms -r 200ms -foe true -rf csv -rff "$D/results.csv" "$@"
