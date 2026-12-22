package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The login must be OpenID Connect: only then is the email address taken from an ID token whose
 * signature, issuer, audience and nonce have been checked.
 */
class OidcScopeTest {

    private static ClientRegistration google(String... scopes) {
        return CommonOAuth2Provider.GOOGLE.getBuilder("google")
                .clientId("id").clientSecret("secret").scope(scopes).build();
    }

    @Test
    void registrationWithOpenidIsAccepted() {
        assertDoesNotThrow(() -> SecurityConfig.requireOpenIdScope(google("openid", "email", "profile")));
    }

    @Test
    void registrationWithoutOpenidIsRefusedWithTheFix() {
        ConfigurationException e = assertThrows(ConfigurationException.class,
                () -> SecurityConfig.requireOpenIdScope(google("email", "profile")));
        assertTrue(e.getMessage().contains("openid"), e.getMessage());
        assertTrue(e.getAction().contains("spring.security.oauth2.client.registration.google.scope=openid,email,profile"),
                e.getAction());
    }

    @Test
    void applicationRefusesToStartWithoutTheOpenidScope() {
        // The scope the deployed application.properties used to carry.
        Throwable failure = assertThrows(Exception.class, () -> SpringApplication.run(WgKeymanApplication.class,
                "--server.port=0",
                "--spring.security.oauth2.client.registration.google.scope=email,profile"));

        Throwable cause = failure;
        while (cause != null && !(cause instanceof ConfigurationException)) {
            cause = cause.getCause();
        }
        assertNotNull(cause, "startup failed for another reason: " + failure);
        assertNotNull(new ConfigurationFailureAnalyzer().analyze(failure), "reported as a plain startup message");
    }
}
