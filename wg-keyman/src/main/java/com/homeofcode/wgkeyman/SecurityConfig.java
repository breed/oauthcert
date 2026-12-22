package com.homeofcode.wgkeyman;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    public SecurityConfig(ObjectProvider<ClientRegistrationRepository> clientRegistrations) {
        ClientRegistrationRepository repository = clientRegistrations.getIfAvailable();
        if (repository instanceof Iterable<?> registrations) {
            for (Object registration : registrations) {
                requireOpenIdScope((ClientRegistration) registration);
            }
        }
    }

    /**
     * Refuse a login provider that is not configured for OpenID Connect.
     *
     * <p>The user's email address is the whole basis for authorization, so it has to come from an
     * ID token whose signature, issuer, audience and nonce Spring Security has validated. That only
     * happens when the {@code openid} scope is requested; without it the address comes from a plain
     * OAuth2 UserInfo lookup. Listing scopes explicitly (say {@code email,profile}) replaces Spring's
     * defaults, so {@code openid} silently drops out unless it is listed too.
     */
    static void requireOpenIdScope(ClientRegistration registration) {
        if (registration.getScopes() == null || !registration.getScopes().contains(OidcScopes.OPENID)) {
            String property = "spring.security.oauth2.client.registration." + registration.getRegistrationId() + ".scope";
            throw new ConfigurationException(
                    "OAuth2 client registration '" + registration.getRegistrationId() + "' does not request the"
                            + " 'openid' scope (" + property + "=" + (registration.getScopes() == null ? ""
                            : String.join(",", registration.getScopes())) + "), so logins would not be validated"
                            + " OpenID Connect logins.",
                    "Add 'openid' to the scope, e.g. " + property + "=openid,email,profile");
        }
    }

    /**
     * Nothing may be loaded or run except this application's own stylesheets and scripts: no inline
     * script or style, no third-party origins, no framing, and forms may only post back here. The
     * templates are written to need nothing more (their CSS and JS live under /css and /js).
     */
    static final String CONTENT_SECURITY_POLICY = "default-src 'none'; script-src 'self'; style-src 'self';"
            + " img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/wg/**").authenticated()
                        .requestMatchers("/", "/error", "/favicon.ico", "/style.css").permitAll()
                        .requestMatchers("/css/**", "/js/**", "/signed-out").permitAll()
                        .requestMatchers("/login/**", "/oauth2/**").permitAll()
                        .anyRequest().authenticated())
                .oauth2Login(oauth2 -> oauth2
                        .defaultSuccessUrl("/wg/", true)
                )
                // POST /logout (CSRF-protected) ends the session. It lands on a page of our own
                // rather than Spring's generated login page, which the policy above would not allow
                // to style itself.
                .logout(logout -> logout
                        .logoutSuccessUrl("/signed-out")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID"))
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                        // Sent on HTTPS responses only, i.e. when the reverse proxy says the client
                        // connection was TLS (see server.forward-headers-strategy).
                        .httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31536000)))
                .csrf(csrf -> csrf.ignoringRequestMatchers("/login/**", "/oauth2/**"));

        return http.build();
    }
}
