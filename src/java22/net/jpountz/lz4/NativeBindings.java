package net.jpountz.lz4;

/*
 * Copyright 2026 the lz4-java contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.nio.ByteBuffer;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import net.jpountz.util.Native;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

final class NativeBindings {
  private NativeBindings() {}

  // Critical calls can delay safepoints. Bound both input and output for heap transfers.
  private static final int MAX_CRITICAL = 64 * 1024;
  private static final boolean DISABLED = Boolean.getBoolean("lz4java.disableFFM");

  private static MethodHandle bind(String name, boolean heap) {
    if (DISABLED) return null;
    Native.load();
    try {
      // Older system-installed JNI libraries lack these exports.
      MemorySegment address = SymbolLookup.loaderLookup().find(name).orElse(null);
      if (address == null) return null;
      FunctionDescriptor type = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
      Linker linker = Linker.nativeLinker();
      return heap ? linker.downcallHandle(address, type, Linker.Option.critical(true))
                  : linker.downcallHandle(address, type);
    } catch (UnsupportedOperationException | IllegalCallerException unavailable) {
      return null;
    }
  }

  private static MemorySegment slice(byte[] array, ByteBuffer buffer, int off, int len) {
    // Absolute offsets are relative to capacity, independent of position and limit.
    MemorySegment segment = array != null ? MemorySegment.ofArray(array)
        : MemorySegment.ofBuffer(buffer.duplicate().clear());
    return segment.asSlice(off, len);
  }

  private static int call(MethodHandle fn, MemorySegment src, MemorySegment dest) {
    try {
      return (int) fn.invokeExact(src, dest, (int) src.byteSize(), (int) dest.byteSize());
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  private static final MethodHandle COMPRESS_HEAP = bind("lz4java_compress", true);

  private static final MethodHandle COMPRESS_DIRECT = bind("lz4java_compress", false);

  static int compress(byte[] src, ByteBuffer srcBuf, int srcOff, int srcLen,
      byte[] dest, ByteBuffer destBuf, int destOff, int maxDestLen) {
    boolean heap = src != null || dest != null;
    MethodHandle fn = heap ? COMPRESS_HEAP : COMPRESS_DIRECT;
    if (fn != null && (!heap || (srcLen <= MAX_CRITICAL && maxDestLen <= MAX_CRITICAL))) {
      return call(fn, slice(src, srcBuf, srcOff, srcLen), slice(dest, destBuf, destOff, maxDestLen));
    }
    return LZ4JNI.LZ4_compress_limitedOutput(src, srcBuf, srcOff, srcLen, dest, destBuf, destOff, maxDestLen);
  }

  private static final MethodHandle DECOMPRESS_HEAP = bind("lz4java_decompress", true);

  private static final MethodHandle DECOMPRESS_DIRECT = bind("lz4java_decompress", false);

  static int decompress(byte[] src, ByteBuffer srcBuf, int srcOff, int srcLen,
      byte[] dest, ByteBuffer destBuf, int destOff, int maxDestLen) {
    boolean heap = src != null || dest != null;
    MethodHandle fn = heap ? DECOMPRESS_HEAP : DECOMPRESS_DIRECT;
    if (fn != null && (!heap || (srcLen <= MAX_CRITICAL && maxDestLen <= MAX_CRITICAL))) {
      return call(fn, slice(src, srcBuf, srcOff, srcLen), slice(dest, destBuf, destOff, maxDestLen));
    }
    return LZ4JNI.LZ4_decompress_safe(src, srcBuf, srcOff, srcLen, dest, destBuf, destOff, maxDestLen);
  }
}
