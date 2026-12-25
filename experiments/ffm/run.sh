#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
J=$(/usr/libexec/java_home -v 25)
L=$(brew --prefix lz4)
D=$PWD/target/ffm
. experiments/ffm/jmh-deps.sh
clang -O3 -dynamiclib -I"$J/include" -I"$J/include/darwin" -I"$L/include" \
  src/jni/net_jpountz_lz4_LZ4JNI.c "$L/lib/liblz4.a" -o "$D/liblz4-java.dylib"
"$J/bin/javac" -proc:full -cp "$D/*" -d "$D" src/java/net/jpountz/{util/Native,lz4/LZ4JNI}.java experiments/ffm/{LZ4Bench,LZ4FFM}.java
"$J/bin/java" --enable-native-access=ALL-UNNAMED -Djava.library.path="$D" -cp "$D:$D/*" \
  org.openjdk.jmh.Main LZ4Bench -f 1 -wi 2 -i 3 -w 200ms -r 200ms -foe true -rf csv -rff "$D/results.csv" "$@"
