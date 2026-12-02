#ifndef TWMAILER_COMMON_HPP
#define TWMAILER_COMMON_HPP

#include <cstdint>
#include <string>
#include <pthread.h>

struct Message {
    std::string sender, receiver, subject, body;
};

// One instance per TCP connection. Never share pendingData between clients.
struct Connection {
    int fd;
    std::string pendingData;
};

bool sendAll(int socketFd, const std::string &data);
bool sendLine(int socketFd, const std::string &line);
bool readLine(Connection &connection, std::string &line);
bool readBody(Connection &connection, std::string &body);
bool sendBody(int socketFd, const std::string &body);
bool isValidUsername(const std::string &username);
bool isValidSubject(const std::string &subject);
bool parseUnsignedNumber(const std::string &text, std::uint64_t &value);
bool parsePort(const std::string &text, unsigned short &port);

// Small scope guard: unlock even when a function returns early or throws.
struct MutexGuard {
    explicit MutexGuard(pthread_mutex_t &mutex);
    ~MutexGuard();
    MutexGuard(const MutexGuard &) = delete;
    MutexGuard &operator=(const MutexGuard &) = delete;
private:
    pthread_mutex_t &mutex;
};
#endif
