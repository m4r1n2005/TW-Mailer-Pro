// Test-only replacement for LDAP. Never linked into twmailer-server.
#include "twmailer-auth.hpp"
#include "twmailer-common.hpp"
AuthResult checkLdapCredentials(const std::string &username, const std::string &password)
{
    if (!isValidUsername(username)) return AuthResult::Invalid;
    if (password == "test-unavailable") return AuthResult::Unavailable;
    return ((username == "alice" || username == "bob" || username == "charlie") &&
            password == "test-password") ? AuthResult::Valid : AuthResult::Invalid;
}
