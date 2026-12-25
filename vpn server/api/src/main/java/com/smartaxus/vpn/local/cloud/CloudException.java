package com.smartaxus.vpn.local.cloud;

/**
 * A call to Smart Axus Cloud did not succeed. {@link #kind} says how; {@link #error} is Cloud's own
 * error word when Cloud answered, such as {@code invalid_enrollment_code}. Neither ever holds a code,
 * a proof, a token or a key, so both may be logged and audited.
 */
public final class CloudException extends Exception {

    private static final long serialVersionUID = 1L;

    public enum Kind {
        /** Cloud could not be reached, or did not answer in time. */
        UNREACHABLE,
        /** Cloud answered with a refusal: {@link #status} and {@link #error} say which. */
        REFUSED,
        /** Cloud answered, but not with something this server understands, or with a redirect. */
        BAD_ANSWER
    }

    private final Kind kind;
    private final int status;
    private final String error;

    public CloudException(Kind kind, int status, String error) {
        super(kind + (status > 0 ? " " + status : "") + (error == null ? "" : " " + error), null, false, false);
        this.kind = kind;
        this.status = status;
        this.error = error;
    }

    public Kind kind() {
        return kind;
    }

    /** The HTTP status Cloud answered with, or 0 if it did not answer. */
    public int status() {
        return status;
    }

    /** Cloud's error word, limited to safe characters, or null. */
    public String error() {
        return error;
    }

    /** A fixed word for the audit log and the dashboard: Cloud's error word, or what went wrong. */
    public String reason() {
        if (error != null) {
            return error;
        }
        return switch (kind) {
            case UNREACHABLE -> "cloud_unreachable";
            case BAD_ANSWER -> "cloud_bad_answer";
            case REFUSED -> "cloud_refused_" + status;
        };
    }
}
