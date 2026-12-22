package com.homeofcode.oauth.wg;

import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.StringReader;
import java.math.BigInteger;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;

/** Each thing that must hold before a signed certificate is taken as the answer to a request. */
class CertificateCheckTest {

    private static final String EMAIL = "user+tag@example.com";
    private static final long HOUR = 3_600_000L;

    private static KeyPair caKeys;
    private static X509CertificateHolder ca;
    private static KeyPair requestKeys;
    private static byte[] wgPublicKey;
    private static PKCS10CertificationRequest csr;
    private static SubjectPublicKeyInfo requestKey;
    private static final Date NOW = new Date();

    @BeforeAll
    static void setUp() throws Exception {
        caKeys = WGProfileFlowTest.rsaKeyPair();
        ca = WGProfileFlowTest.selfSignedCa("Test CA", caKeys);
        requestKeys = WGProfileFlowTest.rsaKeyPair();
        wgPublicKey = Arrays.copyOfRange(WGProfile.generateWireguardKeyPair(), 32, 64);
        csr = WGProfile.buildCsr(EMAIL, requestKeys, wgPublicKey);
        requestKey = csr.getSubjectPublicKeyInfo();
    }

    private static Date at(long hoursFromNow) {
        return new Date(NOW.getTime() + hoursFromNow * HOUR);
    }

    private static String problem(X509CertificateHolder certificate) {
        return WGProfile.certificateProblem(certificate, ca, EMAIL, requestKey, wgPublicKey, NOW);
    }

    /** A certificate built by hand, for the cases the server would never produce. */
    private static X509CertificateHolder issue(String cn, SubjectPublicKeyInfo key, byte[] wgKey) throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, cn).build();
        var builder = new X509v3CertificateBuilder(ca.getSubject(), BigInteger.TEN, at(-1), at(24), subject, key);
        if (wgKey != null) {
            builder.addExtension(new Extension(WGProfile.WG_PUBLIC_KEY_OID, false, new DEROctetString(wgKey)));
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(caKeys.getPrivate()));
    }

    @Test
    void certificateIssuedForTheRequestIsAccepted() throws Exception {
        assertNull(problem(WGProfileFlowTest.sign(csr, ca, caKeys, at(-1), at(24))));
        // and the hand-built equivalent, so the rejections below are down to the one thing changed
        assertNull(problem(issue(EMAIL, requestKey, wgPublicKey)));
    }

    @Test
    void requestNamesTheAddressEvenWithAPlusSign() {
        var commonNames = csr.getSubject().getRDNs(BCStyle.CN);
        assertEquals(1, commonNames.length);
        assertFalse(commonNames[0].isMultiValued());
        assertEquals(EMAIL, commonNames[0].getFirst().getValue().toString());
    }

    @Test
    void signedByAnotherAuthorityIsRejected() throws Exception {
        KeyPair otherKeys = WGProfileFlowTest.rsaKeyPair();
        X509CertificateHolder other = WGProfileFlowTest.selfSignedCa("Test CA", otherKeys);
        assertNotNull(problem(WGProfileFlowTest.sign(csr, other, otherKeys, at(-1), at(24))));
    }

    @Test
    void selfSignedLookalikeIsRejected() throws Exception {
        X500Name subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, EMAIL).build();
        var builder = new X509v3CertificateBuilder(ca.getSubject(), BigInteger.TEN, at(-1), at(24), subject, requestKey);
        builder.addExtension(new Extension(WGProfile.WG_PUBLIC_KEY_OID, false, new DEROctetString(wgPublicKey)));
        X509CertificateHolder selfSigned =
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(requestKeys.getPrivate()));
        assertNotNull(problem(selfSigned));
    }

    @Test
    void expiredOrNotYetValidIsRejected() throws Exception {
        assertNotNull(problem(WGProfileFlowTest.sign(csr, ca, caKeys, at(-48), at(-24))));
        assertNotNull(problem(WGProfileFlowTest.sign(csr, ca, caKeys, at(24), at(48))));
    }

    @Test
    void issuedToAnotherNameIsRejected() throws Exception {
        assertNotNull(problem(issue("someone-else@example.com", requestKey, wgPublicKey)));
        assertNotNull(problem(issue("User+Tag@example.com", requestKey, wgPublicKey)));
    }

    @Test
    void issuedForAnotherRequestKeyIsRejected() throws Exception {
        SubjectPublicKeyInfo otherKey =
                SubjectPublicKeyInfo.getInstance(WGProfileFlowTest.rsaKeyPair().getPublic().getEncoded());
        assertNotNull(problem(issue(EMAIL, otherKey, wgPublicKey)));
    }

    @Test
    void missingOrDifferentWireguardKeyIsRejected() throws Exception {
        assertNotNull(problem(issue(EMAIL, requestKey, null)));
        byte[] otherWgKey = Arrays.copyOfRange(WGProfile.generateWireguardKeyPair(), 32, 64);
        assertNotNull(problem(issue(EMAIL, requestKey, otherWgKey)));
        assertNotNull(problem(issue(EMAIL, requestKey, new byte[31])));
    }

    @Test
    void expiredAuthorityIsRejected() throws Exception {
        X509CertificateHolder good = WGProfileFlowTest.sign(csr, ca, caKeys, at(-1), at(24));
        Date afterTheCaExpired = new Date(ca.getNotAfter().getTime() + HOUR);
        assertNotNull(WGProfile.certificateProblem(good, ca, EMAIL, requestKey, wgPublicKey, afterTheCaExpired));
    }

    @Test
    void textThatIsNotACertificateIsNotRead() throws Exception {
        assertNull(WGProfile.readCertificate(new StringReader("this is not a certificate\n")));
        assertNull(WGProfile.readCertificate(new StringReader("")));
        assertNull(WGProfile.readCertificate(new StringReader(
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")));
        assertNull(WGProfile.readCertificate(new StringReader(WGProfileFlowTest.pem(csr))), "a request is not a certificate");
        assertNotNull(WGProfile.readCertificate(new StringReader(WGProfileFlowTest.pem(ca))));
    }
}
