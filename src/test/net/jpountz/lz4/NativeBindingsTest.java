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
import java.util.Random;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import static org.junit.jupiter.api.Assertions.*;

class NativeBindingsTest {
  @Test
  @EnabledIfSystemProperty(named = "lz4.testJar", matches = "true")
  void selectsVersionedBindings() throws Exception {
    boolean versioned = Runtime.version().feature() >= 22;
    assertEquals(versioned, NativeBindings.class.getResource("NativeBindings.class")
        .toString().contains("META-INF/versions/22/"));
    if (versioned && System.getProperty("lz4.testFFM") != null) {
      for (String name : new String[]{"COMPRESS_HEAP", "COMPRESS_DIRECT", "DECOMPRESS_HEAP", "DECOMPRESS_DIRECT",
          "CREATE", "FREE", "BOUND", "HC", "RESET_HC", "RESET_DIRECT", "RESET_HEAP", "PREFIX_HEAP", "PREFIX_DIRECT"}) {
        var field = NativeBindings.class.getDeclaredField(name);
        field.setAccessible(true);
        assertEquals(Boolean.getBoolean("lz4.testFFM"), field.get(null) != null, name);
      }
    }
  }

  @Test
  void directHighCompressionAndBound() {
    LZ4Factory factory = LZ4Factory.nativeInstance();
    byte[] data = new byte[4096];
    new Random(73).nextBytes(data);
    int bound = NativeBindings.compressBound(data.length);
    assertEquals(factory.highCompressor().maxCompressedLength(data.length), bound);
    ByteBuffer input = buffer(true, data.length).put(2, data);
    ByteBuffer compressed = buffer(true, bound);
    int n = factory.highCompressor(10).compress(input, 2, data.length, compressed, 3, bound);
    ByteBuffer output = buffer(true, data.length);
    assertEquals(data.length, factory.safeDecompressor().decompress(compressed, 3, n, output, 4, data.length));
    assertArrayEquals(data, read(output, data.length));
  }

  private static ByteBuffer buffer(boolean direct, int size) {
    ByteBuffer b = direct ? ByteBuffer.allocateDirect(size + 9) : ByteBuffer.allocate(size + 9);
    return b.position(4).slice();
  }

  @Test
  void nativeRoundTrip() {
    LZ4Factory factory = LZ4Factory.nativeInstance();
    LZ4Compressor compressor = factory.fastCompressor();
    LZ4SafeDecompressor decoder = factory.safeDecompressor();
    for (int size : new int[]{0, 1, 4096, 65536, 65537}) {
      byte[] data = new byte[size];
      new Random(42).nextBytes(data);
      byte[] encoded = compressor.compress(data);
      assertArrayEquals(data, decoder.decompress(encoded, size));
      int bound = compressor.maxCompressedLength(size);
      for (int flags = 0; flags < 8; flags++) {
        ByteBuffer input = buffer((flags & 1) != 0, size).put(2, data);
        ByteBuffer compressed = buffer((flags & 2) != 0, bound);
        ByteBuffer output = buffer((flags & 4) != 0, size);
        input.limit(1).position(1);
        compressed.limit(1);
        output.limit(1);
        int n = compressor.compress(input.isDirect() ? input.asReadOnlyBuffer() : input, 2, size, compressed, 3, bound);
        assertEquals(size, decoder.decompress(compressed, 3, n, output, 4, size));
        assertEquals(1, output.limit());
        assertEquals(0, compressed.position());
        assertArrayEquals(data, read(output, size));
      }
    }
    assertThrows(LZ4Exception.class, () -> decoder.decompress(new byte[]{1, 2}, 10));
    assertThrows(LZ4Exception.class, () -> compressor.compress(new byte[64], new byte[1]));
  }

  private static byte[] read(ByteBuffer output, int size) {
    byte[] bytes = new byte[size];
    output.clear().get(4, bytes);
    return bytes;
  }
}
