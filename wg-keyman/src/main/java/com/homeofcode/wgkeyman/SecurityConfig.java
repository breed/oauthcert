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

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/wg/**").authenticated()
                        .requestMatchers("/", "/error", "/favicon.ico", "/style.css").permitAll()
                        .requestMatchers("/login/**", "/oauth2/**").permitAll()
                        .anyRequest().authenticated())
                .oauth2Login(oauth2 -> oauth2
                        .defaultSuccessUrl("/wg/", true)
                )
                .csrf(csrf -> csrf.ignoringRequestMatchers("/login/**", "/oauth2/**"));

        return http.build();
    }
}
