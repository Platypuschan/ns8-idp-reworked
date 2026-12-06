package org.nethserver.keycloak.mfa;

/** Server session evidence, never an ACR/LoA or user-profile claim. */
final class Proof {
    static boolean factors(String expected, String password, String otp, String passwordStatus, String otpStatus) {
        return expected != null && expected.equals(password) && expected.equals(otp)
            && "SUCCESS".equals(passwordStatus) && "SUCCESS".equals(otpStatus);
    }
    static boolean valid(String value, String epoch, String subject, String generation,
            String state, String mode, long now, long maxAge, long notBefore) {
        if (value == null || epoch == null || epoch.isBlank() || subject == null || generation == null
                || !"ready".equals(state) || !"password_totp".equals(mode) || maxAge < 300 || maxAge > 86400) return false;
        String[] parts = value.split("\\|", -1);
        if (parts.length != 5 || !parts[0].equals("password_totp") || !parts[1].equals(epoch)
                || !parts[2].equals(subject) || !parts[3].equals(generation)) return false;
        try {
            long time = Long.parseLong(parts[4]);
            return time > 0 && time >= notBefore && time <= now && now - time < maxAge;
        } catch (NumberFormatException e) { return false; }
    }
}
