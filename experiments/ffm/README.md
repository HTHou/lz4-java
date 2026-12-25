# LZ4 native binding experiment

Run `bash experiments/ffm/run.sh` from the checkout on macOS with JDK 25,
Homebrew lz4, clang and curl. The script downloads JMH dependencies into
`target/ffm` and writes `results.csv` there. For a longer run, pass
`-f 3 -wi 5 -i 5 -w 1s -r 1s`.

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
