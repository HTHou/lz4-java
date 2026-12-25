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

final class NativeBindings {
  private NativeBindings() {}

  static int compress(byte[] src, ByteBuffer srcBuf, int srcOff, int srcLen,
      byte[] dest, ByteBuffer destBuf, int destOff, int maxDestLen) {
    return LZ4JNI.LZ4_compress_limitedOutput(src, srcBuf, srcOff, srcLen, dest, destBuf, destOff, maxDestLen);
  }

  static int decompress(byte[] src, ByteBuffer srcBuf, int srcOff, int srcLen,
      byte[] dest, ByteBuffer destBuf, int destOff, int maxDestLen) {
    return LZ4JNI.LZ4_decompress_safe(src, srcBuf, srcOff, srcLen, dest, destBuf, destOff, maxDestLen);
  }
}
