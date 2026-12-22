package com.homeofcode.wgkeyman;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import java.nio.charset.StandardCharsets;

@Controller
@RequestMapping("/wg")
public class WgController {

    private static final Logger log = LoggerFactory.getLogger(WgController.class);

    private final WireguardService wireguardService;
    private final SubmitRateLimiter submitRateLimiter;
    private final int submitRateWindowSeconds;

    public WgController(WireguardService wireguardService,
                        @Value("${wgmgr.submit-rate-limit:5}") int submitRateLimit,
                        @Value("${wgmgr.submit-rate-window-seconds:60}") int submitRateWindowSeconds) {
        this.wireguardService = wireguardService;
        this.submitRateWindowSeconds = Math.max(1, submitRateWindowSeconds);
        this.submitRateLimiter = new SubmitRateLimiter(submitRateLimit, this.submitRateWindowSeconds);
    }

    @GetMapping("/")
    public String index(@AuthenticationPrincipal OAuth2User principal, Model model, HttpServletRequest request) {
        String email = emailOf(principal);
        model.addAttribute("email", email);
        model.addAttribute("name", principal.getAttribute("name"));

        if (!isAuthorized(principal, email, request)) {
            return "wg-unauthorized";
        }

        return "wg-upload";
    }

    @PostMapping("/submit")
    public String submitPublicKey(@AuthenticationPrincipal OAuth2User principal,
                                   @RequestParam("publicKey") String publicKey,
                                   Model model,
                                   HttpServletRequest request,
                                   HttpServletResponse response) {
        String email = emailOf(principal);
        model.addAttribute("email", email);
        model.addAttribute("name", principal.getAttribute("name"));

        // Every accepted change rewrites the peers file and reloads WireGuard, so cap how often one
        // account can ask. Counted before any other check so rejected submissions count too.
        if (!submitRateLimiter.tryAcquire(email != null ? email : principal.getName())) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(submitRateWindowSeconds));
            model.addAttribute("error", "Too many key submissions. Please wait a minute and try again.");
            model.addAttribute("publicKey", publicKey);
            return "wg-upload";
        }

        if (!isAuthorized(principal, email, request)) {
            return "wg-unauthorized";
        }

        WireguardService.WireguardResult result = wireguardService.processPublicKey(email, publicKey);

        if (!result.valid()) {
            model.addAttribute("error", result.errorMessage());
            model.addAttribute("publicKey", publicKey);
            return "wg-upload";
        }

        model.addAttribute("commonName", result.commonName());
        model.addAttribute("wireguardPublicKey", result.wireguardPublicKey());
        model.addAttribute("wireguardConfig", result.wireguardConfig());
        // Only whether there was a problem reaches the page, which shows fixed text for it. What the
        // problem was (command output, paths) is in the log, next to this line naming the user.
        boolean notApplied = result.warningMessage() != null;
        if (notApplied) {
            log.warn("Key for {} was saved, but the WireGuard reload failed; see the preceding log lines",
                    forLog(email));
        }
        model.addAttribute("warning", notApplied);
        return "wg-result";
    }

    /**
     * Re-generate and download the authenticated user's config. The config and filename are derived
     * server-side from the authenticated principal and the user's registered key — nothing from the
     * request body is echoed back (avoids reflected-file-download and Content-Disposition injection).
     */
    @PostMapping("/download")
    public ResponseEntity<byte[]> downloadConfig(@AuthenticationPrincipal OAuth2User principal,
                                                 HttpServletRequest request) {
        String email = emailOf(principal);
        if (!isAuthorized(principal, email, request)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }

        String publicKey = wireguardService.getPeerPublicKey(email);
        if (publicKey == null) {
            // No key registered yet — nothing to download.
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }

        String config = wireguardService.generateWireguardConfig(email, publicKey);
        String filename = email.replaceAll("[^A-Za-z0-9._-]", "_") + ".conf";

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(config.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The identity this user is authorized by: their email address in the form {@code users.lst} is
     * matched in (see {@link WgKeymanConfig#normalizeCn}), or {@code null} if the provider gave none.
     */
    private static String emailOf(OAuth2User principal) {
        Object email = principal.getAttribute("email");
        return email instanceof String s && !s.isBlank() ? WgKeymanConfig.normalizeCn(s) : null;
    }

    /**
     * Whether this login may use the service: the provider vouches for the email address, and the
     * address is in the users list. Every refusal is logged, with enough to see who tried and why
     * they were turned away.
     */
    private boolean isAuthorized(OAuth2User principal, String email, HttpServletRequest request) {
        String reason;
        if (email == null) {
            reason = "the provider supplied no email address";
        } else if (!isEmailVerified(principal)) {
            reason = "the provider does not assert email_verified=true";
        } else if (!wireguardService.isAuthorizedUser(email)) {
            reason = "not in the users list";
        } else {
            return true;
        }
        log.warn("Denied {} {} to email={} subject={} from {}: {}", request.getMethod(), request.getRequestURI(),
                forLog(email), forLog(principal.getName()), request.getRemoteAddr(), reason);
        endSession(request);
        return false;
    }

    /**
     * A login that turned out not to be allowed in has no use for a session. Without this, anyone
     * with an account at the identity provider would hold an authenticated session here until it
     * timed out, and "try a different account" would silently reuse it.
     */
    private static void endSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }

    /**
     * Whether the OAuth provider asserts the user's email is verified. Fails closed: the claim must
     * be present and be the boolean {@code true}. A provider that says nothing about verification
     * (or says it in some other form) is not vouching for the address, and the address is all that
     * authorization rests on.
     */
    private boolean isEmailVerified(OAuth2User principal) {
        return Boolean.TRUE.equals(principal.getAttribute("email_verified"));
    }

    /** A value from the identity provider made safe to put on one log line. */
    private static String forLog(String value) {
        if (value == null) {
            return "(none)";
        }
        String cleaned = value.replaceAll("[\\p{Cntrl}\\s]+", "_");
        return cleaned.length() > 200 ? cleaned.substring(0, 200) + "..." : cleaned;
    }
}
