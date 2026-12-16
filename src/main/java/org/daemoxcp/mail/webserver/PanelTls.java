package org.daemoxcp.mail.webserver;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.logging.Level;
import javax.net.ssl.*;

/**
 * The panel's own TLS: the context made from the certificate and key the panel was given (PEM), or from its
 * keystore, and the self-signed certificate made when there is none yet.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4l). Made with it, which it holds in server; it holds
 * this in tls.
 */
final class PanelTls {

    private final SSLMailServer server;

    PanelTls(SSLMailServer server) {
        this.server = server;
    }

    // ============== SSL SETUP ==============

    SSLContext createSSLContext() throws Exception {
        String jarDir = server.getJarDirectory();
        Path keystorePath = Paths.get(jarDir, org.daemoxcp.mail.system.Product.SLUG + ".jks");
        String keystorePassword = org.daemoxcp.mail.system.Product.SLUG;

        if (!Files.exists(keystorePath)) {
            SSLMailServer.LOGGER.info("Generating self-signed SSL certificate...");
            generateSelfSignedCertificate(keystorePath.toString(), keystorePassword);
        }

        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(keyStore, keystorePassword.toCharArray());

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("SunX509");
        tmf.init(keyStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        return sslContext;
    }

    /**
     * Create SSL context from PEM certificate and key content
     * The certificate (with its chain) and the private key both come as PEM text.
     */
    SSLContext createSSLContextFromPEM(String certContent, String keyContent) throws Exception {
        // Normalize certificate content (fix newlines)
        certContent = normalizePEM(certContent);
        keyContent = normalizePEM(keyContent);

        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");

        // Load all certificates from the cert content (may contain chain)
        List<java.security.cert.X509Certificate> certChain = new ArrayList<>();
        try (java.io.InputStream certStream = new java.io.ByteArrayInputStream(certContent.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            java.util.Collection<? extends java.security.cert.Certificate> certs = cf.generateCertificates(certStream);
            for (java.security.cert.Certificate c : certs) {
                java.security.cert.X509Certificate x509 = (java.security.cert.X509Certificate) c;
                certChain.add(x509);
            }
        } catch (Exception e) {
            // Said once, through the panel's log (before: a stack trace on the terminal); the caller gets the error.
            SSLMailServer.LOGGER.warning("The panel's certificate (PEM) is not readable: " + e.getMessage());
            throw e;
        }

        if (certChain.isEmpty()) {
            throw new IllegalArgumentException("No valid certificates found in certificate content");
        }

        // Load private key
        java.security.PrivateKey privateKey = loadPrivateKeyFromString(keyContent);

        // Build certificate chain array
        java.security.cert.Certificate[] chainArray = certChain.toArray(new java.security.cert.Certificate[0]);

        // Create key store with full certificate chain
        KeyStore keystore = KeyStore.getInstance(KeyStore.getDefaultType());
        keystore.load(null, null);

        // Set the private key with the FULL certificate chain
        keystore.setKeyEntry("server-key", privateKey, new char[0], chainArray);

        // Also add certificates to trust store
        for (int i = 0; i < certChain.size(); i++) {
            keystore.setCertificateEntry("cert-" + i, certChain.get(i));
        }

        // Create key manager factory
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keystore, new char[0]);

        // Create trust manager factory
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(keystore);

        // Create SSL context - try TLS 1.3 first, fallback to TLS
        SSLContext sslContext;
        try {
            sslContext = SSLContext.getInstance("TLSv1.3");
        } catch (Exception e) {
            sslContext = SSLContext.getInstance("TLS");
            SSLMailServer.LOGGER.warning("TLSv1.3 not available: the panel's TLS context is the JDK's default");
        }
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        // One line through the panel's log (before: a block of debug lines on the terminal at every start)
        SSLMailServer.LOGGER.info("SSL context created from PEM content: " + certChain.size() + " certificate(s), key "
                + privateKey.getAlgorithm());
        return sslContext;
    }

    /**
     * Normalizes PEM content by fixing newlines and removing extra whitespace.
     */
    private String normalizePEM(String pem) {
        return org.daemoxcp.mail.security.PemTls.normalize(pem);
    }

    /**
     * Load private key from PEM string
     */
    private java.security.PrivateKey loadPrivateKeyFromString(String keyContent) throws Exception {
        // The same read as the check of menu option 2 (PemTls, finding 243).
        return org.daemoxcp.mail.security.PemTls.privateKey(keyContent);
    }

    private void generateSelfSignedCertificate(String keystorePath, String password) {
        try {
            // Built here, not with Shell.run: keytool runs once, at the first start from the terminal, with the
            // terminal's input and output (inheritIO)
            ProcessBuilder pb = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-alias", org.daemoxcp.mail.system.Product.SLUG,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "3650",
                "-keystore", keystorePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=DaemoxCP Mail, OU=Mail, O=FreeBSD, L=Unknown, ST=Unknown, C=US"
            );
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.inheritIO();
            Process p = pb.start();
            p.waitFor();
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Failed to generate certificate", e);
        }
    }
}
