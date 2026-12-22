package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Response headers, sign-out, and session handling of the web UI. */
@WebMvcTest({WgController.class, RootController.class})
@Import(SecurityConfig.class)
class WebHardeningTest {

    private static final String KEY = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private WireguardService wireguardService;

    @MockitoBean
    private WgKeymanConfig wgKeymanConfig;

    private static OAuth2User user(String email) {
        return new DefaultOAuth2User(Collections.emptyList(),
                Map.of("email", email, "name", "Some One", "email_verified", true, "sub", "12345"), "sub");
    }

    private String uploadPage() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        return mockMvc.perform(get("/wg/").with(oauth2Login().oauth2User(user("test@example.com"))))
                .andExpect(view().name("wg-upload")).andReturn().getResponse().getContentAsString();
    }

    private String resultPage() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        when(wireguardService.processPublicKey("test@example.com", KEY)).thenReturn(
                WireguardService.WireguardResult.success("test@example.com", KEY, "[Interface]\nAddress = 10.0.0.5/32\n"));
        return mockMvc.perform(post("/wg/submit").with(oauth2Login().oauth2User(user("test@example.com")))
                        .with(csrf()).param("publicKey", KEY))
                .andExpect(view().name("wg-result")).andReturn().getResponse().getContentAsString();
    }

    private String unauthorizedPage() throws Exception {
        return mockMvc.perform(get("/wg/").with(oauth2Login().oauth2User(user("stranger@example.com"))))
                .andExpect(view().name("wg-unauthorized")).andReturn().getResponse().getContentAsString();
    }

    @Test
    void pagesCarryAContentSecurityPolicyWithoutInlineAllowances() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        mockMvc.perform(get("/wg/").with(oauth2Login().oauth2User(user("test@example.com"))))
                .andExpect(header().string("Content-Security-Policy", containsString("default-src 'none'")))
                .andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
                .andExpect(header().string("Content-Security-Policy", containsString("style-src 'self'")))
                .andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
                .andExpect(header().string("Content-Security-Policy", containsString("form-action 'self'")))
                .andExpect(header().string("Content-Security-Policy", not(containsString("unsafe"))));
    }

    @Test
    void policyAlsoCoversResponsesToAnonymousVisitors() throws Exception {
        mockMvc.perform(get("/wg/"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().exists("Content-Security-Policy"));
    }

    @Test
    void httpsResponsesCarryStrictTransportSecurity() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        mockMvc.perform(get("/wg/").secure(true).with(oauth2Login().oauth2User(user("test@example.com"))))
                .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")));
    }

    @Test
    void pagesNeedNothingThePolicyForbids() throws Exception {
        // 'self'-only script and style sources mean no inline <style>, style="", <script> body or on* handler.
        for (String page : List.of(uploadPage(), resultPage(), unauthorizedPage())) {
            assertFalse(page.contains("<style"), "inline <style> block");
            assertFalse(page.matches("(?s).*\\sstyle\\s*=.*"), "inline style attribute");
            assertFalse(page.matches("(?s).*\\son[a-z]+\\s*=\\s*\".*"), "inline event handler");
            assertFalse(page.matches("(?s).*<script(?![^>]*\\ssrc=)[^>]*>.*"), "inline <script>");
            assertTrue(page.matches("(?s).*<link[^>]+rel=\"stylesheet\"[^>]+href=\"/css/[a-z-]+\\.css\".*"), "stylesheet link");
        }
        assertTrue(resultPage().contains("<script src=\"/js/wg-result.js\""));
    }

    @Test
    void stylesheetsAndScriptAreServedWithoutSigningIn() throws Exception {
        for (String asset : List.of("/css/wg-upload.css", "/css/wg-result.css", "/css/wg-unauthorized.css", "/js/wg-result.js")) {
            mockMvc.perform(get(asset)).andExpect(status().isOk());
        }
    }

    @Test
    void signedInPagesOfferSignOut() throws Exception {
        for (String page : List.of(uploadPage(), resultPage())) {
            assertTrue(page.matches("(?s).*<form[^>]+action=\"/logout\"[^>]+method=\"post\".*"), page);
        }
    }

    @Test
    void signOutEndsTheSessionAndLandsOnAPublicPage() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/logout").session(session).with(oauth2Login().oauth2User(user("test@example.com"))).with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/signed-out"));
        assertTrue(session.isInvalid());

        MvcResult page = mockMvc.perform(get("/signed-out"))
                .andExpect(status().isOk())
                .andExpect(view().name("wg-signed-out"))
                .andReturn();
        assertFalse(page.getResponse().getContentAsString().contains("<style"));
    }

    @Test
    void signOutNeedsACsrfToken() throws Exception {
        mockMvc.perform(post("/logout").with(oauth2Login().oauth2User(user("test@example.com"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void unauthorizedLoginDoesNotKeepASession() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(get("/wg/").session(session).with(oauth2Login().oauth2User(user("stranger@example.com"))))
                .andExpect(view().name("wg-unauthorized"));
        assertTrue(session.isInvalid(), "a signed-in but unauthorized user is left with a live session");
    }

    @Test
    void authorizedLoginKeepsItsSession() throws Exception {
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(get("/wg/").session(session).with(oauth2Login().oauth2User(user("test@example.com"))))
                .andExpect(view().name("wg-upload"));
        assertFalse(session.isInvalid());
    }

    @Test
    void resultPageDoesNotRepeatWhateverTheWarningSays() throws Exception {
        // Even if a detailed message reaches the page model, the page shows fixed text only.
        when(wireguardService.isAuthorizedUser("test@example.com")).thenReturn(true);
        when(wireguardService.processPublicKey("test@example.com", KEY)).thenReturn(
                WireguardService.WireguardResult.successWithWarning("test@example.com", KEY, "[Interface]\n",
                        "WireGuard sync command failed (exit code 1): sudo: a password is required /opt/wg-keyman/data/peers.conf"));

        String page = mockMvc.perform(post("/wg/submit").with(oauth2Login().oauth2User(user("test@example.com")))
                        .with(csrf()).param("publicKey", KEY))
                .andExpect(view().name("wg-result")).andReturn().getResponse().getContentAsString();

        assertTrue(page.contains("Server configuration may not have been applied"), "no warning shown at all");
        assertFalse(page.contains("sudo"), "command output on the page");
        assertFalse(page.contains("/opt/wg-keyman"), "file path on the page");
        assertFalse(page.contains("exit code"), "process detail on the page");
    }
}
