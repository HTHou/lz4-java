#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
jar=${1:?Pass a packaged multi-release lz4-java jar}
D=$PWD/target/ffm
J=${JAVA_HOME:?Set JAVA_HOME to a JDK 22+ installation}
. experiments/ffm/jmh-deps.sh
mkdir -p "$D/jarbench"
cp="$jar:$D/jarbench:$D/*"
"$J/bin/javac" -proc:full -cp "$cp" -d "$D/jarbench" experiments/ffm/JarBench.java
for run in ffm jni; do
  disable=false
  backends=native,unsafe,safe
  if [[ $run == jni ]]; then disable=true; backends=native; fi
  "$J/bin/java" --enable-native-access=ALL-UNNAMED -Dlz4java.disableFFM="$disable" \
    -cp "$cp" org.openjdk.jmh.Main JarBench -p backend="$backends" \
    -f 1 -wi 2 -i 3 -w 200ms -r 200ms -foe true -rf csv -rff "$D/jar-$run.csv"
done
