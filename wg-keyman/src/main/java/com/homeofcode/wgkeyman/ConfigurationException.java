package com.homeofcode.wgkeyman;

/**
 * The deployment's configuration is unusable or unsafe, and the application must not start with
 * it. {@link ConfigurationFailureAnalyzer} turns it into a plain startup message.
 */
public class ConfigurationException extends RuntimeException {

    private final String action;

    /**
     * @param description what is wrong
     * @param action what the administrator should change
     */
    public ConfigurationException(String description, String action) {
        super(description);
        this.action = action;
    }

    public String getAction() {
        return action;
    }
}
