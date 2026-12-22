package com.homeofcode.oauth.wg;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import picocli.CommandLine;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.Callable;

public class WGProfile {

    // Custom OID for wireguard public key extension (under private enterprise arc)
    public static final ASN1ObjectIdentifier WG_PUBLIC_KEY_OID = new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1");

    /** Where a build may place the certificate authority's certificate, next to {@code /authUrl}. */
    static final String BUNDLED_CA_CERT = "/ca.crt";

    static int screenWidth = 80;
    static String authUrl;

    public static void main(String[] args) {
        try {
            var authUrlStream = WGProfile.class.getResourceAsStream("/authUrl");
            if (authUrlStream == null) {
                throw new IOException("/authUrl missing from jar file.");
            }
            authUrl = new String(authUrlStream.readAllBytes()).trim();
        } catch (IOException e) {
            System.out.println(screenWidth);
            Cli.error("Internal error: " + e.getMessage());
            System.exit(2);
        }
        CommandLine commandLine = new CommandLine(new Cli());
        screenWidth = commandLine.getCommandSpec().usageMessage().autoWidth(true).width();
        if (screenWidth < 20) screenWidth = 80;
        System.exit(commandLine.execute(args));
    }

    /**
     * Generate a wireguard key pair (Curve25519).
     * Returns a byte array where the first 32 bytes are the private key
     * and the last 32 bytes are the public key.
     */
    static byte[] generateWireguardKeyPair() {
        SecureRandom random = new SecureRandom();
        byte[] privateKey = new byte[32];
        random.nextBytes(privateKey);

        // Clamp the private key per Curve25519 spec
        privateKey[0] &= 248;
        privateKey[31] &= 127;
        privateKey[31] |= 64;

        // Generate public key using X25519 base point multiplication
        byte[] publicKey = x25519ScalarMultBase(privateKey);

        byte[] keyPair = new byte[64];
        System.arraycopy(privateKey, 0, keyPair, 0, 32);
        System.arraycopy(publicKey, 0, keyPair, 32, 32);
        Arrays.fill(privateKey, (byte) 0);
        return keyPair;
    }

    /**
     * X25519 scalar multiplication with base point.
     * Uses BouncyCastle's X25519 implementation.
     */
    static byte[] x25519ScalarMultBase(byte[] scalar) {
        byte[] publicKey = new byte[32];
        org.bouncycastle.math.ec.rfc7748.X25519.scalarMultBase(scalar, 0, publicKey, 0);
        return publicKey;
    }

    /**
     * Build the signing request: subject {@code CN=<email>}, with the WireGuard public key as a
     * requested extension.
     *
     * <p>The subject is assembled from its parts rather than parsed from the text
     * {@code "CN=" + email}: in that notation (RFC 2253) {@code +} joins several values into one
     * name component, so an address like {@code user+tag@example.com} is not a valid name.
     */
    static PKCS10CertificationRequest buildCsr(String email, KeyPair signingKeys, byte[] wgPublicKey)
            throws IOException, OperatorCreationException {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, email).build();
        Extensions extensions = new Extensions(new Extension(WG_PUBLIC_KEY_OID, false, new DEROctetString(wgPublicKey)));
        var builder = new JcaPKCS10CertificationRequestBuilder(subject, signingKeys.getPublic());
        builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions);
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signingKeys.getPrivate()));
    }

    /**
     * Create {@code file} with the given content, readable and writable by its owner only.
     *
     * <p>Whatever is at that path now is removed first; if it is a symbolic link, the link is
     * removed, not what it points to. The file is then created with {@code CREATE_NEW} and
     * {@code NOFOLLOW_LINKS}, so if something reappears at the path in between (the working
     * directory may be one other people can write to) the write fails instead of going through
     * it. The permissions are part of the creation, so the content is never readable by others,
     * not even briefly.
     */
    static void writeOwnerOnly(Path file, byte[] content) throws IOException {
        Files.deleteIfExists(file);
        Set<OpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        FileAttribute<?>[] attributes = Files.getFileStore(file.toAbsolutePath().getParent()).supportsFileAttributeView("posix")
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (SeekableByteChannel channel = Files.newByteChannel(file, options, attributes)) {
            ByteBuffer buffer = ByteBuffer.wrap(content);
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        }
    }

    /**
     * Write a WireGuard private key to an owner-only file, in the form {@code wg genkey} produces
     * (base64, one line). The key never becomes a {@link String}, which could not be erased, and the
     * encoded copy made here is wiped; wiping {@code privateKey} itself is up to the caller.
     */
    static void writePrivateKeyFile(Path file, byte[] privateKey) throws IOException {
        byte[] encoded = Base64.getEncoder().encode(privateKey);
        byte[] line = Arrays.copyOf(encoded, encoded.length + 1);
        line[encoded.length] = '\n';
        try {
            writeOwnerOnly(file, line);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(line, (byte) 0);
        }
    }

    /** Read one PEM certificate; null if the text is not (or not yet) a certificate. */
    static X509CertificateHolder readCertificate(Reader pem) {
        try (PEMParser parser = new PEMParser(pem)) {
            return parser.readObject() instanceof X509CertificateHolder certificate ? certificate : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /**
     * Why {@code certificate} is not the answer to the request this run made, or null if it is. It
     * must be signed by the expected certificate authority, be valid now, name the same address,
     * certify the key the request was made with, and carry the WireGuard public key that was asked
     * for. Without these checks any file that shows up under the expected name would do.
     */
    static String certificateProblem(X509CertificateHolder certificate, X509CertificateHolder ca, String email,
                                     SubjectPublicKeyInfo requestKey, byte[] wgPublicKey, Date now) {
        try {
            if (!ca.isValidOn(now)) {
                return "the certificate authority's own certificate is not valid at this time";
            }
            if (!certificate.isSignatureValid(new JcaContentVerifierProviderBuilder().build(ca))) {
                return "it was not signed by the expected certificate authority";
            }
        } catch (Exception e) {
            return "its signature could not be checked against the certificate authority";
        }
        if (!certificate.isValidOn(now)) {
            return "it is not valid at this time (valid from " + certificate.getNotBefore() + " to "
                    + certificate.getNotAfter() + ")";
        }
        RDN[] commonNames = certificate.getSubject().getRDNs(BCStyle.CN);
        if (commonNames.length != 1 || commonNames[0].isMultiValued()
                || !(commonNames[0].getFirst().getValue() instanceof ASN1String name)
                || !email.equals(name.getString())) {
            return "it was not issued to " + email;
        }
        if (!certificate.getSubjectPublicKeyInfo().equals(requestKey)) {
            return "it was issued for a different request than the one this run created";
        }
        Extension wgExtension = certificate.getExtension(WG_PUBLIC_KEY_OID);
        if (wgExtension == null) {
            return "it does not carry a WireGuard public key";
        }
        // The extension's value is the 32 key bytes themselves, as the request carried them and
        // as the signing server copies them.
        if (!Arrays.equals(wgExtension.getExtnValue().getOctets(), wgPublicKey)) {
            return "it carries a different WireGuard public key than the one this run generated";
        }
        return null;
    }

    @CommandLine.Command(name = "WGProfile", mixinStandardHelpOptions = true, description = "Generate a CSR with wireguard public key for signing.")
    static class Cli implements Callable<Integer> {

        static {
            // make sure we don't miss any exceptions
            Thread.setDefaultUncaughtExceptionHandler((t, te) -> te.printStackTrace());
            System.setProperty("java.util.logging.SimpleFormatter.format", "%1$tF %1$tT %4$s %5$s%n");
        }

        @CommandLine.Parameters(index = "0", description = "email")
        private String email;

        @CommandLine.Option(names = "-d", description = "working directory for certificates.")
        private final File workingDirectory = new File(".");

        @CommandLine.Option(names = "--ca-cert", paramLabel = "<file>",
                description = "certificate (PEM) of the authority that signs the request. The signed"
                        + " certificate is only accepted if this authority issued it. Not needed if the"
                        + " jar was built with one.")
        private File caCertFile;

        static void wrapOutput(String str) {
            var line = new CommandLine.Help.Column(screenWidth, 0, CommandLine.Help.Column.Overflow.WRAP);
            var txtTable = CommandLine.Help.TextTable.forColumns(
                    CommandLine.Help.defaultColorScheme(CommandLine.Help.Ansi.AUTO), line);
            txtTable.indentWrappedLines = 0;
            txtTable.addRowValues(str);
            System.out.print(txtTable);
            System.out.flush();
        }

        static void error(String message) {
            wrapOutput(CommandLine.Help.Ansi.AUTO.string("@|red " + message + "|@"));
        }

        static void info(String message) {
            wrapOutput(CommandLine.Help.Ansi.AUTO.string("@|blue " + message + "|@"));
        }

        /** The authority's certificate: the one named on the command line, else the one in the jar. */
        private X509CertificateHolder loadCaCertificate() throws IOException {
            String source;
            String pem;
            if (caCertFile != null) {
                source = caCertFile.getPath();
                pem = Files.readString(caCertFile.toPath());
            } else {
                try (InputStream bundled = WGProfile.class.getResourceAsStream(BUNDLED_CA_CERT)) {
                    if (bundled == null) {
                        return null;
                    }
                    source = "the certificate built into this jar";
                    pem = new String(bundled.readAllBytes(), StandardCharsets.US_ASCII);
                }
            }
            X509CertificateHolder ca = readCertificate(new StringReader(pem));
            if (ca == null) {
                throw new IOException(source + " is not a PEM certificate.");
            }
            return ca;
        }

        @Override
        public Integer call() throws Exception {

            /* validate all the parameters first */
            if (!email.matches("[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}")) {
                error(String.format("Invalid email address: %s", email));
                return 2;
            }
            if (!workingDirectory.isDirectory()) {
                error(String.format("%s is not a valid working directory.", workingDirectory.getCanonicalPath()));
                return 2;
            }
            // Before anything is generated: without the authority's certificate there is nothing to
            // check the signed certificate against, and the run could not be completed safely.
            X509CertificateHolder ca;
            try {
                ca = loadCaCertificate();
            } catch (IOException e) {
                error("Could not load the certificate authority's certificate: " + e.getMessage());
                return 2;
            }
            if (ca == null) {
                error("No certificate authority certificate to check the signed certificate against. Get the"
                        + " signing server's CA certificate from its administrator and pass it with --ca-cert <file>.");
                return 2;
            }

            Path directory = workingDirectory.toPath();
            Path csrFile = directory.resolve(email + ".csr");
            Path signedFile = directory.resolve(email + ".crt");
            Path keyFile = directory.resolve(email + ".key");
            String signedPath = signedFile.toAbsolutePath().normalize().toString();
            String keyPath = keyFile.toAbsolutePath().normalize().toString();

            // A certificate left from an earlier run belongs to an earlier key. (Deleting a
            // symbolic link removes the link, not its target.)
            if (Files.exists(signedFile, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Files.delete(signedFile);
                    info(String.format("Deleted %s.", signedPath));
                } catch (IOException e) {
                    error(String.format("Could not remove %s.", signedPath));
                    return 2;
                }
            }

            /* generate the wireguard key pair; the private half goes straight to its file and is
               then wiped, rather than staying in memory while we wait for the signature */
            byte[] wgKeyPair = generateWireguardKeyPair();
            byte[] wgPrivateKey = Arrays.copyOfRange(wgKeyPair, 0, 32);
            byte[] wgPublicKey = Arrays.copyOfRange(wgKeyPair, 32, 64);
            try {
                writePrivateKeyFile(keyFile, wgPrivateKey);
            } finally {
                Arrays.fill(wgKeyPair, (byte) 0);
                Arrays.fill(wgPrivateKey, (byte) 0);
            }
            String wgPublicKeyBase64 = Base64.getEncoder().encodeToString(wgPublicKey);

            /* generate RSA key pair for CSR signing; it is needed for nothing else */
            var gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            KeyPair pair = gen.generateKeyPair();
            PKCS10CertificationRequest csr = buildCsr(email, pair, wgPublicKey);
            SubjectPublicKeyInfo requestKey = csr.getSubjectPublicKeyInfo();
            pair = null;

            var csrPem = new StringWriter();
            try (var csrPemWriter = new JcaPEMWriter(csrPem)) {
                csrPemWriter.writeObject(csr);
            }
            writeOwnerOnly(csrFile, csrPem.toString().getBytes(StandardCharsets.US_ASCII));

            info(String.format("Please go to %s to get the file %s signed and put the signed file in %s.", authUrl,
                    csrFile.toAbsolutePath().normalize(), signedPath));

            String waitingString = String.format("Waiting for %s  ", signedPath);
            System.out.print(waitingString);
            var pattern = new char[]{'|', '/', '-', '\\', '|', '/', '-', '\\'};
            var patternIndex = 0;
            while (!Files.exists(signedFile)) {
                System.out.printf("\b%c", pattern[patternIndex]);
                System.out.flush();
                patternIndex = (patternIndex + 1) % pattern.length;
                Thread.sleep(1000);
            }

            /* the file is there; is it the certificate we asked for? (A download may still be
               in progress, so an unreadable file gets a few more seconds.) */
            X509CertificateHolder certificate = null;
            for (int attempt = 0; attempt < 5 && certificate == null; attempt++) {
                if (attempt > 0) {
                    Thread.sleep(1000);
                }
                try {
                    certificate = readCertificate(new StringReader(Files.readString(signedFile)));
                } catch (IOException | RuntimeException e) {
                    certificate = null;
                }
            }
            String problem = certificate == null ? "it is not a PEM certificate"
                    : certificateProblem(certificate, ca, email, requestKey, wgPublicKey, new Date());
            if (problem != null) {
                System.out.printf("\b\u274c\n");
                System.out.flush();
                error(String.format("%s was not accepted: %s.", signedPath, problem));
                info(String.format("Nothing has been set up. Run the command again to start over; the key in %s"
                        + " will be replaced.", keyPath));
                return 1;
            }
            System.out.printf("\b\u2705\n");
            System.out.flush();

            System.out.println();
            info(String.format("The certificate is signed by the expected authority, is issued to %s, and carries"
                    + " your WireGuard public key. It is valid until %s.", email, certificate.getNotAfter()));
            info(String.format("Wireguard public key: %s", wgPublicKeyBase64));
            info(String.format("Your WireGuard private key is in %s, which only you can read. It is not shown"
                    + " here; do not paste it anywhere but your own WireGuard configuration.", keyPath));
            info("To get a WireGuard configuration, sign in to your wg-keyman server with this address and submit"
                    + " the public key above. Then put the contents of the private key file on the PrivateKey"
                    + " line of the configuration it gives you.");

            return 0;
        }
    }
}
