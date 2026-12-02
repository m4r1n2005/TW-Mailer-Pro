#include "twmailer-auth.hpp"
#include "twmailer-common.hpp"
#include <cstdlib>
#include <iostream>
#include <ldap.h>

// Uses the assignment's internal LDAP endpoint. StartTLS is mandatory here:
// credentials must not be sent to LDAP over an unencrypted connection.
AuthResult checkLdapCredentials(const std::string &username, const std::string &password)
{
    if (!isValidUsername(username) || password.empty() ||
        password.find('\0') != std::string::npos) return AuthResult::Invalid;

    LDAP *ldap = nullptr;
    int rc = ldap_initialize(&ldap, "ldap://ldap.technikum-wien.at:389");
    if (rc != LDAP_SUCCESS || !ldap) return AuthResult::Unavailable;

    // All return paths below unbind, releasing the LDAP connection.
    int version = LDAP_VERSION3;
    int requireCert = LDAP_OPT_X_TLS_DEMAND;
    int tlsContext = 0; // Rebuild the client TLS context using these options.
    timeval timeout{5, 0};
    if (ldap_set_option(ldap, LDAP_OPT_PROTOCOL_VERSION, &version) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ldap, LDAP_OPT_NETWORK_TIMEOUT, &timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ldap, LDAP_OPT_TIMEOUT, &timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ldap, LDAP_OPT_REFERRALS, LDAP_OPT_OFF) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ldap, LDAP_OPT_X_TLS_REQUIRE_CERT, &requireCert) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ldap, LDAP_OPT_X_TLS_NEWCTX, &tlsContext) != LDAP_OPT_SUCCESS ||
        ldap_start_tls_s(ldap, nullptr, nullptr) != LDAP_SUCCESS) {
        std::cerr << "LDAP connection or TLS setup failed.\n";
        ldap_unbind_ext_s(ldap, nullptr, nullptr);
        return AuthResult::Unavailable;
    }

    std::string dn;
    // Optional administrator-supplied template, if anonymous search is disabled.
    // Example format only: uid={user},ou=People,dc=technikum-wien,dc=at
    // Confirm the real FH DN before setting it. Usernames are strictly validated.
    const char *pattern = std::getenv("TWMAILER_LDAP_DN_TEMPLATE");
    if (pattern && *pattern) {
        dn = pattern;
        std::size_t pos = dn.find("{user}");
        if (pos == std::string::npos || dn.find("{user}", pos + 6) != std::string::npos) {
            std::cerr << "Invalid LDAP DN template.\n";
            ldap_unbind_ext_s(ldap, nullptr, nullptr);
            return AuthResult::Unavailable;
        }
        dn.replace(pos, 6, username);
    } else {
        // Find the real DN using a subtree search. No guessed OU is hardcoded.
        std::string filter = "(uid=" + username + ")";
        char noAttributes[] = "1.1";
        char *attributes[] = {noAttributes, nullptr};
        LDAPMessage *result = nullptr;
        rc = ldap_search_ext_s(ldap, "dc=technikum-wien,dc=at", LDAP_SCOPE_SUBTREE,
                               filter.c_str(), attributes, 0, nullptr, nullptr,
                               &timeout, 2, &result);
        if (rc != LDAP_SUCCESS) {
            if (result) ldap_msgfree(result);
            std::cerr << "LDAP search failed: " << ldap_err2string(rc) << '\n';
            ldap_unbind_ext_s(ldap, nullptr, nullptr);
            return AuthResult::Unavailable;
        }
        int count = ldap_count_entries(ldap, result);
        if (count == 1) {
            char *found = ldap_get_dn(ldap, ldap_first_entry(ldap, result));
            if (found) { dn = found; ldap_memfree(found); }
        }
        ldap_msgfree(result);
        if (dn.empty()) {
            ldap_unbind_ext_s(ldap, nullptr, nullptr);
            return count == 0 ? AuthResult::Invalid : AuthResult::Unavailable;
        }
    }

    berval credentials{};
    credentials.bv_len = password.size();
    credentials.bv_val = const_cast<char *>(password.data());
    rc = ldap_sasl_bind_s(ldap, dn.c_str(), LDAP_SASL_SIMPLE, &credentials,
                         nullptr, nullptr, nullptr);
    ldap_unbind_ext_s(ldap, nullptr, nullptr);
    if (rc == LDAP_SUCCESS) return AuthResult::Valid;
    if (rc == LDAP_INVALID_CREDENTIALS || rc == LDAP_NO_SUCH_OBJECT)
        return AuthResult::Invalid;
    std::cerr << "LDAP bind failed: " << ldap_err2string(rc) << '\n';
    return AuthResult::Unavailable;
}
