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

    // Construct the FH LDAP Distinguished Name.
    std::string dn = "uid=" + username +
                    ",ou=People,dc=technikum-wien,dc=at";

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
