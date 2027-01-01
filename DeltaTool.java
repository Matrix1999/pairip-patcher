/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

// DeltaTool.java — compute/verify reseam IdentityCrisis GDIFF deltas (source = APK entries region -> original APK)
import com.nothome.delta.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.util.zip.*;

public class DeltaTool {
    static class LimitSource implements SeekableSource {
        private final RandomAccessFile raf;
        private final long limit;
        private long pos;
        LimitSource(String path, long limit) throws IOException {
            this.raf = new RandomAccessFile(path, "r");
            this.limit = limit;
        }
        public void seek(long p) { this.pos = p; }
        public int read(ByteBuffer dst) {
            try {
                long avail = limit - pos;
                if (avail <= 0) return -1;
                int want = (int)Math.min(dst.remaining(), avail);
                byte[] tmp = new byte[want];
                raf.seek(pos);
                int n = raf.read(tmp, 0, want);
                if (n <= 0) return -1;
                dst.put(tmp, 0, n);
                pos += n;
                return n;
            } catch (IOException e) { throw new RuntimeException(e); }
        }
        public void close() throws IOException { raf.close(); }
    }

    static long crcOf(String path) throws IOException {
        CRC32 crc = new CRC32();
        try (InputStream in = new FileInputStream(path)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) crc.update(buf, 0, n);
        }
        return crc.getValue();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("usage: DeltaTool make <strippedApk> <limit> <originalBase> <outDelta>");
            System.err.println("       DeltaTool verify <signedApk> <deltaAsset> <originalBase> <tmpOut>");
            System.exit(2);
        }
        if (args[0].equals("make")) {
            String src = args[1];
            long limit = Long.parseLong(args[2]);
            String target = args[3];
            String out = args[4];
            long size = new File(target).length();
            long crc = crcOf(target);
            try (LimitSource source = new LimitSource(src, limit);
                 DataOutputStream dos = new DataOutputStream(new GZIPOutputStream(new BufferedOutputStream(new FileOutputStream(out))))) {
                dos.writeLong(size);
                dos.writeLong(crc);
                Delta delta = new Delta();
                delta.setChunkSize(256);
                try (InputStream tin = new BufferedInputStream(new FileInputStream(target))) {
                    delta.compute(source, tin, new GDiffWriter(dos));
                }
                dos.flush();
            }
        } else if (args[0].equals("verify")) {
            String signedApk = args[1];
            String deltaFile = args[2];
            String originalBase = args[3];
            String tmpOut = args[4];
            long size, crc;
            try (DataInputStream in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(new FileInputStream(deltaFile))));
                 RandomAccessFile raf = new RandomAccessFile(signedApk, "r");
                 CheckedOutputStream out = new CheckedOutputStream(new BufferedOutputStream(new FileOutputStream(tmpOut)), new CRC32())) {
                size = in.readLong();
                crc = in.readLong();
                new GDiffPatcher().patch(new RandomAccessFileSeekableSource(raf), in, out);
            }
            long outSize = new File(tmpOut).length();
            long outCrc = crcOf(tmpOut);
            boolean same = outSize == new File(originalBase).length() && outSize == size && outCrc == crc;
            if (same) {
                try (InputStream a = new FileInputStream(tmpOut); InputStream b = new FileInputStream(originalBase)) {
                    byte[] ba = new byte[65536], bb = new byte[65536];
                    long off = 0;
                    while (true) {
                        int na = a.read(ba), nb = b.read(bb);
                        if (na != nb) { same = false; System.out.println("length mismatch at " + off); break; }
                        if (na < 0) break;
                        for (int i = 0; i < na; i++) if (ba[i] != bb[i]) { same = false; System.out.println("diff at " + (off + i)); break; }
                        if (!same) break;
                        off += na;
                    }
                }
            }
            System.out.println("size=" + outSize + " crc=" + Long.toHexString(outCrc) + " equal=" + same);
            if (!same) System.exit(1);
        } else {
            System.err.println("unknown command");
            System.exit(2);
        }
    }
}
