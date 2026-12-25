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
import java.util.Random;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HashBindingsTest {
  @Test
  @EnabledIfSystemProperty(named = "lz4.testJar", matches = "true")
  void selectsBindings() throws Exception {
    boolean versioned = Runtime.version().feature() >= 22;
    assertEquals(versioned, HashBindings.class.getResource("HashBindings.class")
        .toString().contains("META-INF/versions/22/"));
    if (versioned && System.getProperty("lz4.testFFM") != null) {
      for (String name : new String[]{"CREATE", "FREE"}) {
        var field = HashBindings.class.getDeclaredField(name);
        field.setAccessible(true);
        assertEquals(Boolean.getBoolean("lz4.testFFM"), field.get(null) != null, name);
      }
      for (String prefix : new String[]{"HEAP", "DIRECT", "UPDATE", "DIGEST"}) {
        for (int bits : new int[]{32, 64}) {
          var field = HashBindings.class.getDeclaredField(prefix + bits);
          field.setAccessible(true);
          assertEquals(Boolean.getBoolean("lz4.testFFM"), field.get(null) != null, field.getName());
        }
      }
    }
  }

  @Test
  void matchesJavaAcrossCriticalLimit() {
    XXHashFactory ref = XXHashFactory.safeInstance();
    XXHashFactory lib = XXHashFactory.nativeInstance();
    int seed32 = 0x81234567;
    long seed64 = 0x8123456789abcdefL;
    byte[] data = new byte[65550];
    new Random(42).nextBytes(data);
    ByteBuffer direct = ByteBuffer.allocateDirect(data.length + 3).position(3).slice();
    direct.put(data).limit(1).position(1);
    try (StreamingXXHash32 stream32 = lib.newStreamingHash32(seed32);
         StreamingXXHash64 stream64 = lib.newStreamingHash64(seed64)) {
      for (int len : new int[]{0, 1, 31, 32, 4096, 65536, 65537}) {
        int h32 = ref.hash32().hash(data, 5, len, seed32);
        long h64 = ref.hash64().hash(data, 5, len, seed64);
        assertEquals(h32, lib.hash32().hash(data, 5, len, seed32));
        assertEquals(h64, lib.hash64().hash(data, 5, len, seed64));
        assertEquals(h32, lib.hash32().hash(direct.asReadOnlyBuffer(), 5, len, seed32));
        assertEquals(h64, lib.hash64().hash(direct, 5, len, seed64));
        assertEquals(1, direct.position());
        assertEquals(1, direct.limit());
        stream32.reset();
        stream64.reset();
        stream32.update(data, 5, len);
        stream64.update(data, 5, len);
        assertEquals(h32, stream32.getValue());
        assertEquals(h64, stream64.getValue());
        stream32.update(data, 5 + len, 2);
        stream64.update(data, 5 + len, 2);
        assertEquals(ref.hash32().hash(data, 5, len + 2, seed32), stream32.getValue());
        assertEquals(ref.hash64().hash(data, 5, len + 2, seed64), stream64.getValue());
      }
    }
  }
}
