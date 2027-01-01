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

import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;

/** Import a PKCS#8 EC private key + X.509 cert into a JKS keystore. */
public class Pk8ToJks {
    public static void main(String[] args) throws Exception {
        if (args.length != 5) {
            System.err.println("usage: Pk8ToJks <pk8> <der> <out.jks> <alias> <password>");
            System.exit(2);
        }
        byte[] pk = Files.readAllBytes(Paths.get(args[0]));
        byte[] der = Files.readAllBytes(Paths.get(args[1]));
        KeyFactory kf = KeyFactory.getInstance("EC");
        PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pk));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Certificate cert = cf.generateCertificate(new ByteArrayInputStream(der));
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        ks.setKeyEntry(args[3], priv, args[4].toCharArray(), new Certificate[] { cert });
        try (OutputStream os = Files.newOutputStream(Paths.get(args[2]))) {
            ks.store(os, args[4].toCharArray());
        }
        System.out.println("wrote " + args[2] + " alias=" + args[3]
                + " key=" + priv.getAlgorithm() + "/" + priv.getFormat()
                + " cert=" + cert.getType());
    }
}
