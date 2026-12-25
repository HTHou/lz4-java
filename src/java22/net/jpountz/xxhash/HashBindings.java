package net.jpountz.xxhash;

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
import static java.lang.foreign.ValueLayout.JAVA_LONG;

final class HashBindings {
  private HashBindings() {}

  // Limit the time spent pinning heap input in a critical downcall.
  private static final int MAX_CRITICAL = 64 * 1024;

  private static MethodHandle bind(String name, FunctionDescriptor type, boolean heap) {
    if (Boolean.getBoolean("lz4java.disableFFM")) return null;
    Native.load();
    try {
      MemorySegment address = SymbolLookup.loaderLookup().find(name).orElse(null);
      if (address == null) return null;
      Linker linker = Linker.nativeLinker();
      return heap ? linker.downcallHandle(address, type, Linker.Option.critical(true))
                  : linker.downcallHandle(address, type);
    } catch (UnsupportedOperationException | IllegalCallerException unavailable) {
      return null;
    }
  }

  private static final FunctionDescriptor HASH32 = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT);
  private static final MethodHandle HEAP32 = bind("lz4java_xxh32", HASH32, true);
  private static final MethodHandle DIRECT32 = bind("lz4java_xxh32", HASH32, false);
  private static final MethodHandle UPDATE32 = bind("lz4java_xxh32_update",
      FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, JAVA_INT), true);
  private static final MethodHandle DIGEST32 = bind("lz4java_xxh32_digest",
      FunctionDescriptor.of(JAVA_INT, ADDRESS), false);

  static int XXH32(byte[] input, int off, int len, int seed) {
    if (HEAP32 == null || len > MAX_CRITICAL) {
      return XXHashJNI.XXH32(input, off, len, seed);
    }
    try {
      return (int) HEAP32.invokeExact(
          MemorySegment.ofArray(input).asSlice(off, len), len, seed);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static int XXH32BB(ByteBuffer input, int off, int len, int seed) {
    if (DIRECT32 == null) {
      return XXHashJNI.XXH32BB(input, off, len, seed);
    }
    try {
      return (int) DIRECT32.invokeExact(
          MemorySegment.ofBuffer(input.duplicate().clear()).asSlice(off, len), len, seed);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static void XXH32_update(long state, byte[] input, int off, int len) {
    if (UPDATE32 == null || len > MAX_CRITICAL) {
      XXHashJNI.XXH32_update(state, input, off, len);
      return;
    }
    try {
      UPDATE32.invokeExact(
          MemorySegment.ofAddress(state), MemorySegment.ofArray(input).asSlice(off, len), len);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static int XXH32_digest(long state) {
    if (DIGEST32 == null) {
      return XXHashJNI.XXH32_digest(state);
    }
    try {
      return (int) DIGEST32.invokeExact(
          MemorySegment.ofAddress(state));
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  private static final FunctionDescriptor HASH64 = FunctionDescriptor.of(JAVA_LONG, ADDRESS, JAVA_INT, JAVA_LONG);
  private static final MethodHandle HEAP64 = bind("lz4java_xxh64", HASH64, true);
  private static final MethodHandle DIRECT64 = bind("lz4java_xxh64", HASH64, false);
  private static final MethodHandle UPDATE64 = bind("lz4java_xxh64_update",
      FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, JAVA_INT), true);
  private static final MethodHandle DIGEST64 = bind("lz4java_xxh64_digest",
      FunctionDescriptor.of(JAVA_LONG, ADDRESS), false);

  static long XXH64(byte[] input, int off, int len, long seed) {
    if (HEAP64 == null || len > MAX_CRITICAL) {
      return XXHashJNI.XXH64(input, off, len, seed);
    }
    try {
      return (long) HEAP64.invokeExact(
          MemorySegment.ofArray(input).asSlice(off, len), len, seed);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static long XXH64BB(ByteBuffer input, int off, int len, long seed) {
    if (DIRECT64 == null) {
      return XXHashJNI.XXH64BB(input, off, len, seed);
    }
    try {
      return (long) DIRECT64.invokeExact(
          MemorySegment.ofBuffer(input.duplicate().clear()).asSlice(off, len), len, seed);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static void XXH64_update(long state, byte[] input, int off, int len) {
    if (UPDATE64 == null || len > MAX_CRITICAL) {
      XXHashJNI.XXH64_update(state, input, off, len);
      return;
    }
    try {
      UPDATE64.invokeExact(
          MemorySegment.ofAddress(state), MemorySegment.ofArray(input).asSlice(off, len), len);
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  static long XXH64_digest(long state) {
    if (DIGEST64 == null) {
      return XXHashJNI.XXH64_digest(state);
    }
    try {
      return (long) DIGEST64.invokeExact(
          MemorySegment.ofAddress(state));
    } catch (RuntimeException | Error e) {
      throw e;
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
  }

  private static final MethodHandle CREATE = bind("lz4java_xxh_create",
      FunctionDescriptor.of(ADDRESS, JAVA_LONG, JAVA_INT), false);
  private static final MethodHandle FREE = bind("lz4java_xxh_free",
      FunctionDescriptor.ofVoid(ADDRESS, JAVA_INT), false);

  static long create(long seed, int bits) {
    if (CREATE != null && FREE != null) {
      try {
        long state = ((MemorySegment) CREATE.invokeExact(seed, bits)).address();
        if (state == 0) throw new OutOfMemoryError("Cannot allocate XXHash state");
        return state;
      } catch (RuntimeException | Error e) {
        throw e;
      } catch (Throwable e) {
        throw new AssertionError(e);
      }
    }
    return bits == 32 ? XXHashJNI.XXH32_init((int) seed) : XXHashJNI.XXH64_init(seed);
  }

  static void free(long state, int bits) {
    if (CREATE != null && FREE != null) {
      try {
        FREE.invokeExact(MemorySegment.ofAddress(state), bits);
        return;
      } catch (RuntimeException | Error e) {
        throw e;
      } catch (Throwable e) {
        throw new AssertionError(e);
      }
    }
    if (bits == 32) XXHashJNI.XXH32_free(state);
    else XXHashJNI.XXH64_free(state);
  }
}
