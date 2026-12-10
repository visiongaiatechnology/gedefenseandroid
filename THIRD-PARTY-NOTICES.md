# Third-Party Notices

## JA4 / JA4S fingerprint format

GaiaNet's TLS/QUIC ClientHello telemetry implements the JA4/JA4S fingerprint concept and format
independently in Go. The JA4 specification and reference material originate from FoxIO:

- Project: JA4+ Network Fingerprinting
- Upstream: https://github.com/FoxIO-LLC/ja4
- License: BSD 3-Clause

```text
BSD 3-Clause License

Copyright (c) 2023, FoxIO, LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

This attribution does not imply that FoxIO endorses GeDefense or that the implementation is
byte-identical to the reference library. Fingerprints are diagnostic context, never a standalone
malware verdict.

## Privacy intelligence feeds

The bundled `privacy_intelligence_v1.tsv` is built from audited REFERENCE sources and remains in
the built-in core license corridor (`MIT`, `Apache-2.0`, `MPL-2.0`, `REFERENCE`). GPL/LGPL upstream
blocklists may only enter through `tools/privacy_feed_compiler.py` with an explicit source/license
declaration; the compiler's core path rejects copyleft, CC-BY-NC, BSL/BUSL, PolyForm and unknown
licenses. The parser limit remains 8,192 rules; the current bundled snapshot is deliberately smaller.
No external runtime feed service is required.

## Other components

AndroidX/Zebra Crossing (ZXing) and the vendored Go/WireGuard components retain their own upstream
notices under `third_party/`. Android platform APIs and the Kotlin standard library are used under
their respective platform/SDK terms.
