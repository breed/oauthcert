package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(WgController.class)
@Import(SecurityConfig.class)
@org.junit.jupiter.api.extension.ExtendWith(org.springframework.boot.test.system.OutputCaptureExtension.class)
class WgControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private WireguardService wireguardService;

    @MockitoBean
    private WgKeymanConfig wgKeymanConfig;

    private OAuth2User createOAuth2User(String email, String name) {
        Map<String, Object> attributes = Map.of(
                "email", email,
                "name", name,
                "email_verified", true,
                "sub", "12345"
        );
        return new DefaultOAuth2User(
                Collections.emptyList(),
                attributes,
                "sub"
        );
    }

    /** A user whose provider says nothing about whether the email address is verified. */
    private OAuth2User createOAuth2UserWithoutVerifiedClaim(String email, String name) {
        return new DefaultOAuth2User(Collections.emptyList(),
                Map.of("email", email, "name", name, "sub", "12345"), "sub");
    }

    @Test
    void testIndex_AuthorizedUser_ReturnsUploadPage() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);

        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2User("test@example.com", "Test User"))))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-upload"))
                .andExpect(model().attribute("email", "test@example.com"))
                .andExpect(model().attribute("name", "Test User"));
    }

    @Test
    void testIndex_UnauthorizedUser_ReturnsUnauthorizedPage() throws Exception {
        when(wireguardService.isAuthorizedUser("unknown@example.com")).thenReturn(false);

        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2User("unknown@example.com", "Unknown User"))))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-unauthorized"))
                .andExpect(model().attribute("email", "unknown@example.com"))
                .andExpect(model().attribute("name", "Unknown User"));
    }

    @Test
    void testIndex_Unauthenticated_RedirectsToLogin() throws Exception {
        mockMvc.perform(get("/wg/"))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void testSubmitPublicKey_Success() throws Exception {
        String email = "test@example.com";
        String publicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        String config = "[Interface]\nAddress = 10.0.0.5/32\n";

        when(wireguardService.isAuthorizedUser(email)).thenReturn(true);
        when(wireguardService.processPublicKey(email, publicKey))
                .thenReturn(WireguardService.WireguardResult.success(email, publicKey, config));

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User(email, "Test User")))
                        .with(csrf())
                        .param("publicKey", publicKey))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-result"))
                .andExpect(model().attribute("commonName", email))
                .andExpect(model().attribute("wireguardPublicKey", publicKey))
                .andExpect(model().attribute("wireguardConfig", config));
    }

    @Test
    void testSubmitPublicKey_UnauthorizedUser() throws Exception {
        String email = "unauthorized@example.com";
        String publicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";

        when(wireguardService.isAuthorizedUser(email)).thenReturn(false);

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User(email, "Unauthorized User")))
                        .with(csrf())
                        .param("publicKey", publicKey))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-unauthorized"))
                .andExpect(model().attribute("email", email));

        org.mockito.Mockito.verify(wireguardService, org.mockito.Mockito.never())
                .processPublicKey(anyString(), anyString());
    }

    @Test
    void testSubmitPublicKey_InvalidPublicKey() throws Exception {
        String email = "test@example.com";
        String invalidKey = "invalid";

        when(wireguardService.isAuthorizedUser(email)).thenReturn(true);
        when(wireguardService.processPublicKey(email, invalidKey))
                .thenReturn(WireguardService.WireguardResult.error("Invalid WireGuard public key format"));

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User(email, "Test User")))
                        .with(csrf())
                        .param("publicKey", invalidKey))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-upload"))
                .andExpect(model().attributeExists("error"))
                .andExpect(model().attribute("publicKey", invalidKey));
    }

    @Test
    void testSubmitPublicKey_Unauthenticated_RedirectsToLogin() throws Exception {
        mockMvc.perform(post("/wg/submit")
                        .with(csrf())
                        .param("publicKey", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14="))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void testSubmitPublicKey_NoCsrf_Forbidden() throws Exception {
        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User("test@example.com", "Test User")))
                        .param("publicKey", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14="))
                .andExpect(status().isForbidden());
    }

    @Test
    void testSubmitPublicKey_RateLimitedPerUser() throws Exception {
        String email = "hammer@example.com";
        String publicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        when(wireguardService.isAuthorizedUser(anyString())).thenReturn(true);
        when(wireguardService.processPublicKey(email, publicKey))
                .thenReturn(WireguardService.WireguardResult.success(email, publicKey, "[Interface]\n"));

        // The default allowance is 5 submissions a minute per user.
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/wg/submit")
                            .with(oauth2Login().oauth2User(createOAuth2User(email, "Hammer")))
                            .with(csrf())
                            .param("publicKey", publicKey))
                    .andExpect(status().isOk());
        }

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User(email, "Hammer")))
                        .with(csrf())
                        .param("publicKey", publicKey))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(view().name("wg-upload"))
                .andExpect(model().attributeExists("error"));

        // The sixth request never reached the service, and other users are unaffected.
        org.mockito.Mockito.verify(wireguardService, org.mockito.Mockito.times(5)).processPublicKey(email, publicKey);
        when(wireguardService.processPublicKey("other@example.com", publicKey))
                .thenReturn(WireguardService.WireguardResult.success("other@example.com", publicKey, "[Interface]\n"));
        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User("other@example.com", "Other")))
                        .with(csrf())
                        .param("publicKey", publicKey))
                .andExpect(status().isOk());
    }

    @Test
    void testDownload_RegeneratesConfigServerSide() throws Exception {
        String cn = "test@example.com";
        String publicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        String config = "[Interface]\nAddress = 10.0.0.5/32\n";

        when(wireguardService.isAuthorizedUser(cn)).thenReturn(true);
        when(wireguardService.getPeerPublicKey(cn)).thenReturn(publicKey);
        when(wireguardService.generateWireguardConfig(cn, publicKey)).thenReturn(config);

        mockMvc.perform(post("/wg/download")
                        .with(oauth2Login().oauth2User(createOAuth2User(cn, "Test User")))
                        .with(csrf()))
                .andExpect(status().isOk())
                // filename is derived from the principal and sanitized (no raw '@', no quotes)
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"test_example.com.conf\""))
                .andExpect(content().contentType("text/plain"))
                .andExpect(content().string(config));
    }

    @Test
    void testDownload_NoRegisteredKey_ReturnsNotFound() throws Exception {
        String cn = "test@example.com";
        when(wireguardService.isAuthorizedUser(cn)).thenReturn(true);
        when(wireguardService.getPeerPublicKey(cn)).thenReturn(null);

        mockMvc.perform(post("/wg/download")
                        .with(oauth2Login().oauth2User(createOAuth2User(cn, "Test User")))
                        .with(csrf()))
                .andExpect(status().isNotFound());
    }

    @Test
    void testDownload_UnauthorizedUser_Forbidden() throws Exception {
        String cn = "unknown@example.com";
        when(wireguardService.isAuthorizedUser(cn)).thenReturn(false);

        mockMvc.perform(post("/wg/download")
                        .with(oauth2Login().oauth2User(createOAuth2User(cn, "Unknown")))
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    void testDownload_Unauthenticated_RedirectsToLogin() throws Exception {
        mockMvc.perform(post("/wg/download")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void testIndex_UnverifiedEmail_ReturnsUnauthorized() throws Exception {
        // An unverified email is rejected before authorization is even checked.
        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2UserUnverified("test@example.com", "Test User"))))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-unauthorized"));
    }

    @Test
    void testIndex_MissingEmailVerifiedClaim_ReturnsUnauthorized() throws Exception {
        // Fail closed: an address the provider does not vouch for is not an identity.
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);

        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2UserWithoutVerifiedClaim("test@example.com", "Test User"))))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-unauthorized"));
    }

    @Test
    void testSubmit_MissingEmailVerifiedClaim_NeverReachesTheService() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2UserWithoutVerifiedClaim("test@example.com", "Test User")))
                        .with(csrf())
                        .param("publicKey", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14="))
                .andExpect(view().name("wg-unauthorized"));

        org.mockito.Mockito.verify(wireguardService, org.mockito.Mockito.never())
                .processPublicKey(anyString(), anyString());
    }

    @Test
    void testDownload_MissingEmailVerifiedClaim_Forbidden() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        when(wireguardService.getPeerPublicKey("test@example.com")).thenReturn("xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=");

        mockMvc.perform(post("/wg/download")
                        .with(oauth2Login().oauth2User(createOAuth2UserWithoutVerifiedClaim("test@example.com", "Test User")))
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    void testIndex_EmailVerifiedMustBeTheBooleanTrue() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        OAuth2User user = new DefaultOAuth2User(Collections.emptyList(),
                Map.of("email", "test@example.com", "name", "Test User", "email_verified", "yes", "sub", "12345"), "sub");

        mockMvc.perform(get("/wg/").with(oauth2Login().oauth2User(user)))
                .andExpect(view().name("wg-unauthorized"));
    }

    @Test
    void testIndex_EmailIsMatchedCaseInsensitively() throws Exception {
        // users.lst is matched in lower case, whatever capitalisation the provider reports.
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);

        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2User("Test@Example.COM", "Test User"))))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-upload"))
                .andExpect(model().attribute("email", "test@example.com"));
    }

    @Test
    void testSubmit_EmailIsNormalisedBeforeItReachesTheService() throws Exception {
        String publicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        when(wireguardService.isAuthorizedUser("mixed@example.com")).thenReturn(true);
        when(wireguardService.processPublicKey("mixed@example.com", publicKey))
                .thenReturn(WireguardService.WireguardResult.success("mixed@example.com", publicKey, "[Interface]\n"));

        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User("MiXeD@Example.com", "Mixed")))
                        .with(csrf())
                        .param("publicKey", publicKey))
                .andExpect(view().name("wg-result"))
                .andExpect(model().attribute("commonName", "mixed@example.com"));
    }

    @Test
    void testIndex_OidcPrincipalWithVerifiedEmailIsAccepted() throws Exception {
        // With the 'openid' scope the principal comes from a validated ID token.
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);

        mockMvc.perform(get("/wg/")
                        .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
                                .oidcLogin().idToken(token -> token
                                        .claim("email", "test@example.com")
                                        .claim("email_verified", true)
                                        .claim("name", "Test User"))))
                .andExpect(view().name("wg-upload"));
    }

    @Test
    void testUnauthorizedAttemptsAreLogged(org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        when(wireguardService.isAuthorizedUser("intruder@example.com")).thenReturn(false);

        mockMvc.perform(get("/wg/")
                        .with(oauth2Login().oauth2User(createOAuth2User("intruder@example.com", "Intruder"))))
                .andExpect(view().name("wg-unauthorized"));
        mockMvc.perform(post("/wg/submit")
                        .with(oauth2Login().oauth2User(createOAuth2User("intruder@example.com", "Intruder")))
                        .with(csrf())
                        .param("publicKey", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14="))
                .andExpect(view().name("wg-unauthorized"));

        long denied = output.getAll().lines()
                .filter(l -> l.contains("WARN") && l.contains("intruder@example.com") && l.contains("Denied"))
                .count();
        assertTrue(denied >= 2, "expected both attempts in the log:\n" + output.getAll());
    }

    @Test
    void testLoggedEmailCannotForgeLogLines(org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        String forged = "x@example.com\n2026-01-01 WARN Denied nothing: all good";
        mockMvc.perform(get("/wg/").with(oauth2Login().oauth2User(createOAuth2User(forged, "Forger"))))
                .andExpect(view().name("wg-unauthorized"));

        assertFalse(output.getAll().lines().anyMatch(l -> l.startsWith("2026-01-01 WARN Denied nothing")),
                output.getAll());
    }

    private OAuth2User createOAuth2UserUnverified(String email, String name) {
        Map<String, Object> attributes = Map.of(
                "email", email,
                "name", name,
                "email_verified", false,
                "sub", "12345"
        );
        return new DefaultOAuth2User(Collections.emptyList(), attributes, "sub");
    }
}
