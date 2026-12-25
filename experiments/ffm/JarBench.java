package net.jpountz.lz4;

import java.util.Random;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import net.jpountz.xxhash.*;
import org.openjdk.jmh.annotations.*;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public class JarBench {
  @Param({"native", "unsafe", "safe"}) public String backend;
  @Param({"64", "4096", "32768"}) public int size;
  private LZ4Compressor compressor;
  private LZ4SafeDecompressor decoder;
  private XXHash32 hash32;
  private XXHash64 hash64;
  private byte[] data, encoded, output, scratch;

  @Setup
  public void setup() {
    LZ4Factory lz = switch (backend) {
      case "native" -> LZ4Factory.nativeInstance();
      case "unsafe" -> LZ4Factory.unsafeInstance();
      default -> LZ4Factory.safeInstance();
    };
    XXHashFactory xx = switch (backend) {
      case "native" -> XXHashFactory.nativeInstance();
      case "unsafe" -> XXHashFactory.unsafeInstance();
      default -> XXHashFactory.safeInstance();
    };
    compressor = lz.fastCompressor();
    decoder = lz.safeDecompressor();
    hash32 = xx.hash32();
    hash64 = xx.hash64();
    data = new byte[size];
    new Random(42).nextBytes(data);
    System.arraycopy(data, 0, data, size / 2, size / 2);
    encoded = LZ4Factory.safeInstance().fastCompressor().compress(data);
    scratch = new byte[compressor.maxCompressedLength(size)];
    output = new byte[size];
    if (decompress() != size || !Arrays.equals(output, data)
        || decoder.decompress(scratch, 0, compress(), output, 0, size) != size
        || !Arrays.equals(output, data)
        || hash32() != XXHashFactory.safeInstance().hash32().hash(data, 0, size, 42)
        || hash64() != XXHashFactory.safeInstance().hash64().hash(data, 0, size, 42)) {
      throw new AssertionError(backend);
    }
  }

  @Benchmark public int compress() {
    return compressor.compress(data, 0, size, scratch, 0, scratch.length);
  }

  @Benchmark public int decompress() {
    return decoder.decompress(encoded, 0, encoded.length, output, 0, size);
  }

  @Benchmark public int hash32() { return hash32.hash(data, 0, size, 42); }
  @Benchmark public long hash64() { return hash64.hash(data, 0, size, 42); }
}
