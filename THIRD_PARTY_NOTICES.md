# Third-party notices

This file reproduces notices and licenses for components bundled with, invoked by, or distributed alongside PairIP Patcher. The GNU AGPL v3 text for the project and for Reseam/IdentityCrisis material is in [`LICENSE`](LICENSE). Additional Section 7 terms from upstream are preserved below and apply only to the upstream material they identify.

## Reseam

Source: <https://github.com/arghya339/reseam>

The bundled `reseam` binary and Reseam runtime/patch components are AGPL-3.0-or-later. The following NOTICE is reproduced verbatim:

```text
Reseam NOTICE

This project is licensed under the GNU Affero General Public License,
version 3 or later. The additional terms below apply under section 7 of
that license. They cover only material copyrighted by Reseam
contributors. Files that name other copyright holders, in their headers
or in REUSE.toml, are not covered.

7(b) Author attributions

Copies and modified versions must preserve the attribution
"Copyright (C) 2026 Reseam contributors" in the source and,
where the program displays Appropriate Legal Notices, in those notices.

7(c) Origin

Modified versions must not be presented as the original and must be
marked in reasonable ways as different from it, including by using a
name other than "Reseam".

7(e) Trademarks

This license grants no rights under trademark law to use the name
"Reseam" or its logos.
```

## Identity Crisis

Source: Identity Crisis 1.9.0 patch bundle used by this project.

The following NOTICE is reproduced verbatim. It includes the Identity Crisis copyright, the reproduced Reseam Section 7 notice, and notices for native and Java dependencies included in that bundle:

```text
Identity Crisis NOTICE

Copyright (C) 2026 MadKarma <me@madkarma.top>

Except where otherwise identified, project-owned material is licensed under
AGPL-3.0-or-later. Identity Crisis
is an independent, modified patch bundle and is not an official Reseam
release. Existing author attributions are preserved in the source headers.

The following upstream notice is reproduced verbatim. Its additional terms
apply to the Reseam material used by this project, including the patch SDK;
they do not relicense other third-party material.

Reseam NOTICE

This project is licensed under the GNU Affero General Public License,
version 3 or later. The additional terms below apply under section 7 of
that license. They cover only material copyrighted by Cossale and Reseam
contributors. Files that name other copyright holders, in their headers
or in REUSE.toml, are not covered.

7(b) Author attributions

Copies and modified versions must preserve the attribution
"Copyright (C) 2026 Cossale and Reseam contributors" in the source and,
where the program displays Appropriate Legal Notices, in those notices.

7(c) Origin

Modified versions must not be presented as the original and must be
marked in reasonable ways as different from it, including by using a
name other than "Reseam".

7(e) Trademarks

This license grants no rights under trademark law to use the name
"Reseam" or its logos.

Third-party material

Native sources are under apps/universal/extensions/identity-crisis/src/main/cpp.
Their original notices are also included in signed bundles, under
identity-crisis/ beside this NOTICE file.

ByteHook 1.0.10:
Copyright (c) 2020-2024 ByteDance, Inc.
License: MIT; see LICENSES/MIT.txt. Original notices remain in the source.
The ARM-only port and trampoline allocator are locally modified.

ShadowHook 2.0.1:
Copyright (c) 2021-2026 ByteDance Inc.
Source: https://github.com/bytedance/android-inline-hook/tree/v2.0.1
License: MIT; see LICENSES/MIT.txt and identity-crisis/shadowhook/LICENSE.
The CMake configuration and xDL architecture handling are locally modified
for this project's ARM-only build. Local vendor changes retain MIT terms;
Copyright (c) 2026 MadKarma <me@madkarma.top>.

xDL (included in ShadowHook):
Copyright (c) 2020-2025 HexHacking Team.
License: MIT; see identity-crisis/shadowhook/third_party/xdl/LICENSE.

Linux syscall support (included in ByteHook and ShadowHook):
Copyright (c) 2005-2011 Google Inc. All rights reserved.
License: BSD-3-Clause; the original notice, conditions and disclaimer are
preserved in each third_party/lss/LICENSE.

queue.h (included in ByteHook and ShadowHook):
Copyright (c) 1991, 1993 The Regents of the University of California.
All rights reserved.
License: BSD-3-Clause; see LICENSES/BSD-3-Clause.txt.

tree.h (included in ByteHook and ShadowHook):
Copyright 2002 Niels Provos <provos@citi.umich.edu>. All rights reserved.
License: BSD-2-Clause; see LICENSES/BSD-2-Clause.txt.

LLVM runtime components from Android NDK 30.0.16248370:
libc++, libc++abi, libunwind and compiler-rt; the LLVM Project contributors.
License: Apache-2.0 WITH LLVM-exception; applicable legacy code also offers
MIT terms. See LICENSES/Apache-2.0.txt, LICENSES/LLVM-exception.txt and the
upstream runtime notices in identity-crisis/llvm-runtime.NOTICE.
libIdentityCrisis.so includes the static C++ runtime and statically links
ByteHook and ShadowHook. It also embeds libshadowhook_nothing.so, an MIT-only
ShadowHook stub built without runtime libraries.

Gradle wrapper:
Copyright 2015-2024 the original authors.
License: Apache-2.0; see LICENSES/Apache-2.0.txt.

Bundled extension dependencies

AndroidHiddenApiBypass 6.1: Apache-2.0.
Source: https://github.com/LSPosed/AndroidHiddenApiBypass
License: LICENSES/Apache-2.0.txt.

Bundled patch dependencies

apksig 9.5.1: Apache-2.0.
Source: https://android.googlesource.com/platform/tools/apksig
License: LICENSES/Apache-2.0.txt.

javaxdelta 2.0.1, also bundled with the extension:
Copyright (c) 2001 Torgeir Veimo
Copyright (c) 2002 Nicolas PERIDONT
Copyright (c) 2006 Heiko Klein
Source: https://sourceforge.net/projects/javaxdelta/
License: MIT; see LICENSES/MIT.txt.

smali dexlib2 3.0.9:
Copyright 2012-2024, Google LLC
Source: https://github.com/google/smali
License: BSD-3-Clause; see LICENSES/BSD-3-Clause.txt.

Guava 31.1, used by dexlib2: Apache-2.0.
Source: https://github.com/google/guava
License: LICENSES/Apache-2.0.txt.

GNU Trove 1.0.2, used by javaxdelta: LGPL-2.1-or-later.
Source: https://trove4j.sourceforge.net/
License: LICENSES/LGPL-2.1-or-later.txt.
Its HashFunctions and PrimeFinder classes are Copyright (c) 1999 CERN -
European Organization for Nuclear Research. Permission to use, copy, modify,
distribute and sell this software and its documentation for any purpose is
hereby granted without fee, provided that the above copyright notice appear in
all copies and that both that copyright notice and this permission notice
appear in supporting documentation. CERN makes no representations about the
suitability of this software for any purpose. It is provided "as is" without
expressed or implied warranty.
```

## libandroid-spawn

Source: Termux `libandroid-spawn`, vendored under `portable-app/libandroid-spawn/`.

```text
Copyright (C) 2017 The Android Open Source Project
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
 * Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
 * Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in
   the documentation and/or other materials provided with the
   distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
```

## Runtime components

The portable APK also bundles trimmed CPython 3.14 and OpenJDK 21 runtimes, plus Android/Termux support libraries. Their licenses and notices remain with those components. The jlinked JRE legal directory is packaged under `jre/legal/`; CPython's license text is packaged beside the runtime legal files when available at build time. Python, OpenJDK, Android, ByteHook, ShadowHook, xDL, apksig, dexlib2, Guava, javaxdelta, GNU Trove, and other dependencies are not relicensed by this project's AGPL notice beyond the terms of their respective licenses.
