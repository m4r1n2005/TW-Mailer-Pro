#ifndef TWMAILER_AUTH_HPP
#define TWMAILER_AUTH_HPP
#include <filesystem>
#include <string>

// Distinguish invalid credentials from temporary directory-service failures.
enum class AuthResult { Valid, Invalid, Unavailable };
AuthResult checkLdapCredentials(const std::string &username, const std::string &password);

// Load persistent login state once before starting workers.
bool loadLoginState(const std::filesystem::path &spoolDirectory);
// Check block, authenticate, update and persist under a single auth mutex.
bool login(const std::string &username, const std::string &password, const std::string &ip);
#endif
