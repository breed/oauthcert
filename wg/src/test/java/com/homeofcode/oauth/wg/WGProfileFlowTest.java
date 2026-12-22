package com.homeofcode.oauth.wg;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the command the way a user does: start it in a working directory, have the request signed
 * (here by a throwaway CA that behaves like the oauthcert server), drop the result next to it.
 */
class WGProfileFlowTest {

    private static KeyPair caKeys;
    private static X509CertificateHolder caCert;

    @TempDir
    Path workDir;

    @TempDir
    Path elsewhere;

    private PrintStream originalOut;
    private ByteArrayOutputStream out;
    private ExecutorService executor;

    static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    static X509CertificateHolder selfSignedCa(String name, KeyPair keys) throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, name).build();
        Date now = new Date();
        var builder = new X509v3CertificateBuilder(subject, BigInteger.ONE, new Date(now.getTime() - 3_600_000),
                new Date(now.getTime() + 86_400_000L), subject, SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()));
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate()));
    }

    /** Sign a request the way the oauthcert server does: subject CN and the WireGuard extension are copied. */
    static X509CertificateHolder sign(PKCS10CertificationRequest csr, X509CertificateHolder ca, KeyPair caKeys,
                                      Date notBefore, Date notAfter) throws Exception {
        // The name's value is copied as it is, not converted to text and back (as the server does).
        var cn = csr.getSubject().getRDNs(BCStyle.CN)[0].getFirst().getValue();
        X500Name subject = new X500Name(new RDN[]{new RDN(new AttributeTypeAndValue(BCStyle.CN, cn))});
        var builder = new X509v3CertificateBuilder(ca.getSubject(), new BigInteger(64, new SecureRandom()),
                notBefore, notAfter, subject, csr.getSubjectPublicKeyInfo());
        for (Attribute attribute : csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
            for (ASN1Encodable value : attribute.getAttributeValues()) {
                Extension wg = Extensions.getInstance(value).getExtension(WGProfile.WG_PUBLIC_KEY_OID);
                if (wg != null) {
                    builder.addExtension(wg);
                }
            }
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(caKeys.getPrivate()));
    }

    static String pem(Object object) throws Exception {
        StringWriter text = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(text)) {
            writer.writeObject(object);
        }
        return text.toString();
    }

    @BeforeAll
    static void createCa() throws Exception {
        caKeys = rsaKeyPair();
        caCert = selfSignedCa("Test CA", caKeys);
    }

    @BeforeEach
    void setUp() {
        WGProfile.authUrl = "https://signer.example.com";
        originalOut = System.out;
        out = new ByteArrayOutputStream();
        System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
        executor = Executors.newSingleThreadExecutor();
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow(); // interrupts a command still waiting for its certificate
        System.setOut(originalOut);
    }

    private String output() {
        return out.toString(StandardCharsets.UTF_8);
    }

    /** Options naming the CA the signed certificate must come from. */
    private List<String> caArgs() throws Exception {
        Path caFile = elsewhere.resolve("ca.crt");
        Files.writeString(caFile, pem(caCert));
        return List.of("--ca-cert", caFile.toString());
    }

    private Future<Integer> start(String email) throws Exception {
        List<String> args = new ArrayList<>(List.of("-d", workDir.toString()));
        args.addAll(caArgs());
        args.add(email);
        return executor.submit(() -> new CommandLine(new WGProfile.Cli()).execute(args.toArray(new String[0])));
    }

    private Path awaitCsr(String email, Future<Integer> run) throws Exception {
        Path csr = workDir.resolve(email + ".csr");
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!(Files.isRegularFile(csr, LinkOption.NOFOLLOW_LINKS) && Files.size(csr) > 0)) {
            if (run.isDone()) {
                fail("the command ended (exit " + run.get() + ") without writing " + csr.getFileName() + ":\n" + output());
            }
            assertTrue(System.nanoTime() < deadline, "no request file after 20 seconds:\n" + output());
            Thread.sleep(50);
        }
        return csr;
    }

    private PKCS10CertificationRequest read(Path csr) throws Exception {
        try (PEMParser parser = new PEMParser(Files.newBufferedReader(csr))) {
            return (PKCS10CertificationRequest) parser.readObject();
        }
    }

    private void deliver(String email, String content) throws Exception {
        Path staged = elsewhere.resolve("staged.crt");
        Files.writeString(staged, content);
        Files.move(staged, workDir.resolve(email + ".crt"), StandardCopyOption.ATOMIC_MOVE);
    }

    private X509CertificateHolder signNow(PKCS10CertificationRequest csr) throws Exception {
        Date now = new Date();
        return sign(csr, caCert, caKeys, new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000L));
    }

    @Test
    void addressWithAPlusSignGetsARequestInThatExactName() throws Exception {
        String email = "user+tag@example.com";
        Future<Integer> run = start(email);

        PKCS10CertificationRequest csr = read(awaitCsr(email, run));
        var commonNames = csr.getSubject().getRDNs(BCStyle.CN);
        assertEquals(1, commonNames.length);
        assertFalse(commonNames[0].isMultiValued(), "'+' split the name into two values");
        assertEquals(email, commonNames[0].getFirst().getValue().toString());

        deliver(email, pem(signNow(csr)));
        assertEquals(0, run.get(30, TimeUnit.SECONDS), output());
    }

    @Test
    void privateKeyGoesToAnOwnerOnlyFileAndNeverToTheScreen() throws Exception {
        String email = "someone@example.com";
        Future<Integer> run = start(email);
        PKCS10CertificationRequest csr = read(awaitCsr(email, run));
        X509CertificateHolder cert = signNow(csr);
        deliver(email, pem(cert));
        assertEquals(0, run.get(30, TimeUnit.SECONDS), output());

        Path keyFile = workDir.resolve(email + ".key");
        assertTrue(Files.isRegularFile(keyFile, LinkOption.NOFOLLOW_LINKS), "no private key file:\n" + output());
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
        String privateKey = Files.readString(keyFile).trim();
        byte[] decoded = Base64.getDecoder().decode(privateKey);
        assertEquals(32, decoded.length);

        // It is the key the certificate was issued for.
        byte[] publicKey = WGProfile.x25519ScalarMultBase(decoded);
        byte[] certified = cert.getExtension(WGProfile.WG_PUBLIC_KEY_OID).getExtnValue().getOctets();
        assertArrayEquals(certified, publicKey);

        String shown = output();
        assertFalse(shown.contains(privateKey), "the private key was printed");
        assertFalse(shown.contains("PrivateKey ="), "a PrivateKey line was printed");
        assertTrue(shown.replaceAll("\\s+", " ").contains(Base64.getEncoder().encodeToString(publicKey)),
                "the public key to submit is not shown:\n" + shown);
        // wg-keyman takes a public key from a signed-in user; it has no certificate upload.
        assertFalse(shown.replaceAll("\\s+", " ").contains("Upload the certificate"), shown);
    }

    @Test
    void fileThatIsNotACertificateDoesNotCompleteTheRun() throws Exception {
        String email = "someone@example.com";
        Future<Integer> run = start(email);
        awaitCsr(email, run);

        deliver(email, "this is not a certificate\n");

        assertNotEquals(0, run.get(30, TimeUnit.SECONDS), "accepted a file that is not a certificate:\n" + output());
    }

    @Test
    void requestIsNotWrittenThroughAPlantedLink() throws Exception {
        String email = "someone@example.com";
        Path victim = Files.writeString(elsewhere.resolve("victim.txt"), "precious\n");
        Files.createSymbolicLink(workDir.resolve(email + ".csr"), victim);

        Future<Integer> run = start(email);
        Path csr = awaitCsr(email, run);

        assertEquals("precious\n", Files.readString(victim), "the request was written over the link's target");
        assertFalse(Files.isSymbolicLink(csr));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(csr)));
    }

    @Test
    void privateKeyIsNotWrittenThroughAPlantedLink() throws Exception {
        String email = "someone@example.com";
        Path victim = Files.writeString(elsewhere.resolve("victim.txt"), "precious\n");
        Files.createSymbolicLink(workDir.resolve(email + ".key"), victim);

        Future<Integer> run = start(email);
        awaitCsr(email, run);

        assertEquals("precious\n", Files.readString(victim), "the private key was written over the link's target");
        Path keyFile = workDir.resolve(email + ".key");
        assertFalse(Files.isSymbolicLink(keyFile));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
    }

    @Test
    void certificateFromAnotherAuthorityDoesNotCompleteTheRun() throws Exception {
        String email = "someone@example.com";
        Future<Integer> run = start(email);
        PKCS10CertificationRequest csr = read(awaitCsr(email, run));

        KeyPair otherKeys = rsaKeyPair();
        Date now = new Date();
        // Same name as the real authority; only the key differs.
        deliver(email, pem(sign(csr, selfSignedCa("Test CA", otherKeys), otherKeys,
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000L))));

        assertEquals(1, run.get(30, TimeUnit.SECONDS), output());
        assertTrue(output().replaceAll("\\s+", " ").contains("not signed by the expected certificate authority"), output());
    }

    @Test
    void certificateLeftFromAnEarlierRunDoesNotCompleteTheRun() throws Exception {
        String email = "someone@example.com";
        // A genuine certificate from the same authority for the same address, but for another key:
        // put in place the moment the command starts waiting.
        Future<Integer> earlier = start(email);
        X509CertificateHolder stale = signNow(read(awaitCsr(email, earlier)));
        executor.shutdownNow();
        executor = Executors.newSingleThreadExecutor();
        out.reset();

        Future<Integer> run = start(email);
        awaitCsr(email, run);
        Thread.sleep(300); // the new run has replaced the request and key files by now
        deliver(email, pem(stale));

        assertEquals(1, run.get(30, TimeUnit.SECONDS), output());
    }

    @Test
    void withoutAnAuthorityCertificateNothingIsGenerated() throws Exception {
        List<String> args = List.of("-d", workDir.toString(), "someone@example.com");
        int exit = new CommandLine(new WGProfile.Cli()).execute(args.toArray(new String[0]));

        assertEquals(2, exit, output());
        try (var files = Files.list(workDir)) {
            assertEquals(List.of(), files.toList(), "files were created before the run was known to be completable");
        }
    }

    @Test
    void invalidAddressIsAUsageErrorNotAJvmExit() throws Exception {
        List<String> args = new ArrayList<>(List.of("-d", workDir.toString()));
        args.addAll(caArgs());
        args.add("not-an-address");
        assertEquals(2, new CommandLine(new WGProfile.Cli()).execute(args.toArray(new String[0])));
    }
}
