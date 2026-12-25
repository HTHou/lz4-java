package net.jpountz.lz4;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import net.jpountz.util.Native;
import static java.lang.foreign.ValueLayout.*;

final class LZ4FFM {
  static { Native.load(); }

  private static final Linker LINKER = Linker.nativeLinker();
  private static final SymbolLookup LIB = SymbolLookup.loaderLookup();
  private static final MethodHandle BOUND = LINKER.downcallHandle(
      LIB.find("LZ4_compressBound").orElseThrow(), FunctionDescriptor.of(JAVA_INT, JAVA_INT));

  static int bound(int size) throws Throwable {
    return (int) BOUND.invokeExact(size);
  }

  private static MethodHandle bind(String name, boolean heap) {
    // Only for short, bounded calls in this experiment. Critical calls can delay GC.
    return LINKER.downcallHandle(LIB.find(name).orElseThrow(),
        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT),
        heap ? new Linker.Option[]{Linker.Option.critical(true)} : new Linker.Option[0]);
  }

  private final MethodHandle compress, decompress;

  LZ4FFM(boolean heap) {
    compress = bind("LZ4_compress_default", heap);
    decompress = bind("LZ4_decompress_safe", heap);
  }

  int compress(MemorySegment src, MemorySegment dst) throws Throwable {
    return invoke(compress, src, dst);
  }

  int decompress(MemorySegment src, MemorySegment dst) throws Throwable {
    return invoke(decompress, src, dst);
  }

  private static int invoke(MethodHandle fn, MemorySegment src, MemorySegment dst) throws Throwable {
    if (dst.isReadOnly() || src.asOverlappingSlice(dst).isPresent()) {
      throw new IllegalArgumentException();
    }
    return (int) fn.invokeExact(src, dst, Math.toIntExact(src.byteSize()), Math.toIntExact(dst.byteSize()));
  }
}
