# Packaged JAR benchmark

Set JAVA_HOME to JDK 22 or newer and run
`bash experiments/ffm/bench-jar.sh target/mr/lz4-java.jar` with the path to your built
multi-release JAR. The runner downloads JMH into `target/ffm`. It compares the public
array APIs for fast compression, safe decompression, XXHash32 and XXHash64.
The first run uses the default native dispatch, Unsafe and safe Java. The second
forces JNI in separate JVMs. See `target/ffm/jar-ffm.csv` and `target/ffm/jar-jni.csv`.
Use a build with the new native exports and FFM support, since older libraries
will silently fall back to JNI. All decoders receive the same safe Java encoded block.
The quick runs use a single fork and three 200 ms samples per configuration.

# Original binding experiment

Run `bash experiments/ffm/run.sh` from the checkout on macOS with JDK 25,
Homebrew lz4, clang and curl. The script downloads JMH dependencies into
`target/ffm` and writes `results.csv` there.

The benchmark links the checkout's JNI bridge and Homebrew's static liblz4
into one dylib. Both bindings call the same native functions. No factory or
JAR changes are needed. Each trial checks the bound, compressed bytes and
both decoders before timing. Inputs repeat a seeded random half-block twice.
The measured calls reuse buffers and segment views, excluding setup and
public API validation. Scores are ns/op, lower is better.

Direct buffers use ordinary downcalls. Heap arrays use critical downcalls
to avoid copying. This is an experiment only. Critical calls may delay GC,
and the 64 KiB test limit does not guarantee short pauses. The quick run
uses one fork and short iterations, so repeat with representative data and
measure GC latency before deciding on production use.
