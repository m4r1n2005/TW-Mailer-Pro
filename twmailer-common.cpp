#include "twmailer-common.hpp"
#include <cerrno>
#include <limits>
#include <stdexcept>
#include <sys/socket.h>

// TCP send() may accept fewer bytes than requested.
bool sendAll(int socketFd, const std::string &data)
{
    std::size_t totalSent = 0;
    while (totalSent < data.size()) {
        ssize_t sent = send(socketFd, data.data() + totalSent,
                            data.size() - totalSent, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return false;
        totalSent += static_cast<std::size_t>(sent);
    }
    return true;
}

bool sendLine(int socketFd, const std::string &line)
{
    return sendAll(socketFd, line + "\n");
}

// Extract one line, keeping any following bytes for the next call.
bool readLine(Connection &connection, std::string &line)
{
    line.clear();
    std::size_t searchFrom = 0;
    char buffer[4096];
    while (true) {
        std::size_t pos = connection.pendingData.find('\n', searchFrom);
        if (pos != std::string::npos) {
            line = connection.pendingData.substr(0, pos);
            connection.pendingData.erase(0, pos + 1);
            // Accept CRLF in addition to the required LF format.
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        // Already searched these bytes; don't search a long line repeatedly.
        searchFrom = connection.pendingData.size();
        ssize_t received = recv(connection.fd, buffer, sizeof(buffer), 0);
        if (received < 0 && errno == EINTR) continue;
        if (received <= 0) return false;
        connection.pendingData.append(buffer, static_cast<std::size_t>(received));
    }
}

// Preserve empty lines, including trailing empty lines. No fixed body limit.
bool readBody(Connection &connection, std::string &body)
{
    body.clear();
    std::string line;
    while (readLine(connection, line)) {
        if (line == ".") return true;
        body += line;
        body += '\n';
    }
    return false; // Missing terminating dot: do not save the message.
}

bool sendBody(int socketFd, const std::string &body)
{
    if (!sendAll(socketFd, body)) return false;
    // Basic-version files can lack a final newline.
    if (!body.empty() && body.back() != '\n' && !sendAll(socketFd, "\n"))
        return false;
    return sendLine(socketFd, ".");
}

bool isValidUsername(const std::string &username)
{
    if (username.empty() || username.size() > 8) return false;
    for (char c : username) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

bool isValidSubject(const std::string &subject)
{
    return subject.size() <= 80 && subject.find('\n') == std::string::npos &&
           subject.find('\r') == std::string::npos && subject.find('\0') == std::string::npos;
}

// Strict decimal parser: no signs, whitespace or overflow.
bool parseUnsignedNumber(const std::string &text, std::uint64_t &value)
{
    if (text.empty()) return false;
    value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return false;
        unsigned digit = c - '0';
        if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    return true;
}

bool parsePort(const std::string &text, unsigned short &port)
{
    std::uint64_t value;
    if (!parseUnsignedNumber(text, value) || value == 0 || value > 65535) return false;
    port = static_cast<unsigned short>(value);
    return true;
}

MutexGuard::MutexGuard(pthread_mutex_t &m) : mutex(m)
{
    if (pthread_mutex_lock(&mutex) != 0) throw std::runtime_error("mutex lock failed");
}
MutexGuard::~MutexGuard()
{
    pthread_mutex_unlock(&mutex);
}
