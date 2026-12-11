package com.ective.model;

/**
 * Operational decision taken during the Respond stage of the Ective pipeline.
 */
public enum ActionDecision {
    ALLOW_AND_LOG,
    NOTIFY_USER,
    CONTAIN_QUARANTINE,
    USER_ALLOWED,
    USER_QUARANTINED
}
