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

final class HashBindings {
  private HashBindings() {}

  static int XXH32(byte[] input, int off, int len, int seed) {
    return XXHashJNI.XXH32(input, off, len, seed);
  }

  static int XXH32BB(ByteBuffer input, int off, int len, int seed) {
    return XXHashJNI.XXH32BB(input, off, len, seed);
  }

  static void XXH32_update(long state, byte[] input, int off, int len) {
    XXHashJNI.XXH32_update(state, input, off, len);
  }

  static int XXH32_digest(long state) {
    return XXHashJNI.XXH32_digest(state);
  }

  static long XXH64(byte[] input, int off, int len, long seed) {
    return XXHashJNI.XXH64(input, off, len, seed);
  }

  static long XXH64BB(ByteBuffer input, int off, int len, long seed) {
    return XXHashJNI.XXH64BB(input, off, len, seed);
  }

  static void XXH64_update(long state, byte[] input, int off, int len) {
    XXHashJNI.XXH64_update(state, input, off, len);
  }

  static long XXH64_digest(long state) {
    return XXHashJNI.XXH64_digest(state);
  }

  static long create(long seed, int bits) {
    return bits == 32 ? XXHashJNI.XXH32_init((int) seed) : XXHashJNI.XXH64_init(seed);
  }

  static void free(long state, int bits) {
    if (bits == 32) XXHashJNI.XXH32_free(state);
    else XXHashJNI.XXH64_free(state);
  }
}
