package net.jpountz.lz4;

import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.*;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public class LZ4Bench {
  @Param({"64", "1024", "4096", "65536"}) public int size;
  @Param({"heap", "direct"}) public String storage;
  private LZ4FFM ffm;
  private Block input, compressed, output, scratch;
  private int length;

  private static class Block {
    final byte[] array;
    final ByteBuffer direct;
    final MemorySegment segment;

    Block(boolean heap, int size) {
      array = heap ? new byte[size] : null;
      direct = heap ? null : ByteBuffer.allocateDirect(size);
      segment = heap ? MemorySegment.ofArray(array) : MemorySegment.ofBuffer(direct);
    }
  }

  @Setup
  public void setup() throws Throwable {
    boolean heap = storage.equals("heap");
    if (heap && size > 65536) throw new IllegalArgumentException();
    ffm = new LZ4FFM(heap);
    int bound = LZ4FFM.bound(size);
    if (bound != LZ4JNI.LZ4_compressBound(size)) throw new AssertionError();
    input = new Block(heap, size);
    output = new Block(heap, size);
    compressed = new Block(heap, bound);
    scratch = new Block(heap, bound);
    byte[] data = new byte[size];
    new Random(42).nextBytes(data);
    System.arraycopy(data, 0, data, size / 2, size / 2);
    input.segment.copyFrom(MemorySegment.ofArray(data));
    length = jniCompress();
    if (length <= 0 || ffmCompress() != length ||
        scratch.segment.asSlice(0, length).mismatch(compressed.segment.asSlice(0, length)) != -1)
      throw new AssertionError("compression mismatch");
    if (ffmDecompress() != size || output.segment.mismatch(input.segment) != -1)
      throw new AssertionError("FFM decode");
    output.segment.fill((byte) 0);
    if (jniDecompress() != size || output.segment.mismatch(input.segment) != -1)
      throw new AssertionError("JNI decode");
  }

  @Benchmark public int jniCompress() {
    return LZ4JNI.LZ4_compress_limitedOutput(input.array, input.direct, 0, size,
        compressed.array, compressed.direct, 0, (int) compressed.segment.byteSize());
  }

  @Benchmark public int ffmCompress() throws Throwable {
    return ffm.compress(input.segment, scratch.segment);
  }

  @Benchmark public int jniDecompress() {
    return LZ4JNI.LZ4_decompress_safe(compressed.array, compressed.direct, 0, length,
        output.array, output.direct, 0, size);
  }

  @Benchmark public int ffmDecompress() throws Throwable {
    return ffm.decompress(compressed.segment.asSlice(0, length), output.segment);
  }
}
