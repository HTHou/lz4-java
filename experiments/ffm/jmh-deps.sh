# Shared by both runners. D is the benchmark output directory.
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
