#include "twmailer-common.hpp"
#include "twmailer-auth.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <vector>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace {
// Initialized once in main, then read-only for the lifetime of the server.
fs::path spoolDirectory;
pthread_mutex_t mailMutex = PTHREAD_MUTEX_INITIALIZER;
struct StoredMessage { std::uint64_t id; fs::path path; };
struct ClientArgs { int fd; std::string ip; };
struct Session { bool authenticated = false; std::string username; };

// Storage functions are only called with mailMutex held. An empty inbox is
// normal, but directory access errors must not be mistaken for an empty inbox.
bool getInboxFiles(const std::string &username, std::vector<StoredMessage> &files)
{
    files.clear();
    fs::path inbox = spoolDirectory / username;
    std::error_code error;
    auto status = fs::symlink_status(inbox, error);
    if (status.type() == fs::file_type::not_found) return true;
    if (error || !fs::is_directory(status)) return false;
    fs::directory_iterator it(inbox, error), end;
    if (error) return false;
    while (it != end) {
        auto entry = *it;
        auto entryStatus = entry.symlink_status(error);
        if (error) return false;
        if (fs::is_regular_file(entryStatus) && entry.path().extension() == ".mail") {
            std::uint64_t id;
            if (parseUnsignedNumber(entry.path().stem().string(), id) && id > 0)
                files.push_back({id, entry.path()});
        }
        it.increment(error);
        if (error) return false;
    }
    std::sort(files.begin(), files.end(), [](const StoredMessage &a, const StoredMessage &b) {
        return a.id < b.id;
    });
    return true;
}

bool readHeader(std::ifstream &input, Message &message)
{
    return static_cast<bool>(std::getline(input, message.sender)) &&
           static_cast<bool>(std::getline(input, message.receiver)) &&
           static_cast<bool>(std::getline(input, message.subject)) &&
           isValidUsername(message.sender) && isValidUsername(message.receiver) &&
           isValidSubject(message.subject);
}

bool loadMessage(const fs::path &path, Message &message)
{
    std::ifstream input(path, std::ios::binary);
    if (!input || !readHeader(input, message)) return false;
    // Read in chunks, preserving the original body (including blank lines).
    char buffer[4096];
    message.body.clear();
    while (input.read(buffer, sizeof(buffer)))
        message.body.append(buffer, sizeof(buffer));
    message.body.append(buffer, static_cast<std::size_t>(input.gcount()));
    return input.eof() && !input.bad();
}

bool saveMessage(const Message &message)
{
    fs::path inbox = spoolDirectory / message.receiver;
    std::vector<StoredMessage> files;
    if (!getInboxFiles(message.receiver, files)) return false;
    std::error_code error;
    fs::create_directories(inbox, error);
    if (error) return false;
    // Hold the mutex from ID allocation through the final rename.
    if (!files.empty() && files.back().id == std::numeric_limits<std::uint64_t>::max())
        return false;
    std::uint64_t id = files.empty() ? 1 : files.back().id + 1;
    fs::path destination = inbox / (std::to_string(id) + ".mail");
    fs::path temporary = inbox / ".message.tmp";
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output << message.sender << '\n' << message.receiver << '\n'
           << message.subject << '\n' << message.body;
    output.close();
    if (!output) { fs::remove(temporary, error); return false; }
    fs::rename(temporary, destination, error);
    if (error) { fs::remove(temporary, error); return false; }
    return true;
}

bool handleSend(Connection &connection, const Session &session)
{
    Message message;
    message.sender = session.username;
    if (!readLine(connection, message.receiver) || !readLine(connection, message.subject) ||
        !readBody(connection, message.body)) return false;
    bool saved = false;
    if (isValidUsername(message.receiver) && isValidSubject(message.subject)) {
        MutexGuard guard(mailMutex);
        saved = saveMessage(message);
        if (!saved) std::cerr << "Mail storage write failed.\n";
    }
    // Never hold the storage lock during socket I/O.
    return sendLine(connection.fd, saved ? "OK" : "ERR");
}

bool handleList(Connection &connection, const Session &session)
{
    std::vector<std::string> subjects;
    bool okay = true;
    {
        MutexGuard guard(mailMutex);
        std::vector<StoredMessage> files;
        okay = getInboxFiles(session.username, files);
        if (okay) {
            for (const StoredMessage &file : files) {
                Message message;
                std::ifstream input(file.path, std::ios::binary);
                // Only the three header lines are read, never the body.
                if (!input || !readHeader(input, message)) { okay = false; break; }
                subjects.push_back(message.subject);
            }
        }
    }
    // LIST has no ERR response in the specification. Close on storage error
    // rather than return a misleading count or inconsistent numbering.
    if (!okay) { std::cerr << "LIST storage read failed.\n"; return false; }
    if (!sendLine(connection.fd, std::to_string(subjects.size()))) return false;
    for (const std::string &subject : subjects)
        if (!sendLine(connection.fd, subject)) return false;
    return true;
}

bool handleRead(Connection &connection, const Session &session)
{
    std::string numberText;
    if (!readLine(connection, numberText)) return false;
    std::uint64_t number;
    if (!parseUnsignedNumber(numberText, number) || number == 0)
        return sendLine(connection.fd, "ERR");
    Message message;
    bool loaded = false;
    {
        MutexGuard guard(mailMutex);
        std::vector<StoredMessage> files;
        if (getInboxFiles(session.username, files) && number <= files.size())
            loaded = loadMessage(files[number - 1].path, message);
    }
    if (!loaded) return sendLine(connection.fd, "ERR");
    // Retain Basic's complete message format, including sender metadata.
    // Confirm with supervisor: Pro refers to SEND, which omits sender in requests.
    return sendLine(connection.fd, "OK") && sendLine(connection.fd, message.sender) &&
           sendLine(connection.fd, message.receiver) && sendLine(connection.fd, message.subject) &&
           sendBody(connection.fd, message.body);
}

bool handleDelete(Connection &connection, const Session &session)
{
    std::string numberText;
    if (!readLine(connection, numberText)) return false;
    std::uint64_t number;
    if (!parseUnsignedNumber(numberText, number) || number == 0)
        return sendLine(connection.fd, "ERR");
    bool removed = false;
    {
        MutexGuard guard(mailMutex);
        std::vector<StoredMessage> files;
        if (getInboxFiles(session.username, files) && number <= files.size()) {
            std::error_code error;
            removed = fs::remove(files[number - 1].path, error) && !error;
        }
    }
    return sendLine(connection.fd, removed ? "OK" : "ERR");
}

bool handleLogin(Connection &connection, Session &session, const std::string &ip)
{
    std::string username, password;
    if (!readLine(connection, username) || !readLine(connection, password)) return false;
    // Consume the entire LOGIN request even if already authenticated.
    if (session.authenticated) return sendLine(connection.fd, "ERR");
    bool success = login(username, password, ip);
    if (success) {
        session.username = username;
        session.authenticated = true;
    }
    return sendLine(connection.fd, success ? "OK" : "ERR");
}

void handleClient(int fd, const std::string &ip)
{
    Connection connection{fd, ""};
    Session session;
    std::string command;
    while (readLine(connection, command)) {
        bool okay;
        if (command == "QUIT") return;
        if (command == "LOGIN") okay = handleLogin(connection, session, ip);
        else if (!session.authenticated) {
            // No unauthorized fields can become commands on this connection.
            sendLine(fd, "ERR");
            return;
        } else if (command == "SEND") okay = handleSend(connection, session);
        else if (command == "LIST") okay = handleList(connection, session);
        else if (command == "READ") okay = handleRead(connection, session);
        else if (command == "DEL") okay = handleDelete(connection, session);
        else { sendLine(fd, "ERR"); return; }
        if (!okay) return;
    }
}

void *clientWorker(void *argument)
{
    ClientArgs *args = static_cast<ClientArgs *>(argument);
    int fd = args->fd;
    try {
        std::string ip = args->ip;
        delete args;
        args = nullptr;
        handleClient(fd, ip);
    } catch (const std::exception &error) {
        std::cerr << "Client worker failed: " << error.what() << '\n';
    } catch (...) {
        std::cerr << "Client worker failed.\n";
    }
    delete args;
    close(fd); // The worker alone owns this connected descriptor.
    return nullptr;
}
}

int main(int argc, char *argv[])
{
    unsigned short port;
    if (argc != 3 || !parsePort(argv[1], port)) {
        std::cerr << "Usage: ./twmailer-server <port> <mail-spool-directoryname>\n";
        return EXIT_FAILURE;
    }
    // Private storage permissions for files created by this process.
    umask(0077);
    std::error_code error;
    spoolDirectory = fs::absolute(argv[2], error);
    if (!error) fs::create_directories(spoolDirectory, error);
    if (error || !fs::is_directory(spoolDirectory, error) || !loadLoginState(spoolDirectory)) {
        std::cerr << "Cannot initialize mail spool or persistent blacklist.\n";
        return EXIT_FAILURE;
    }
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) { perror("socket"); return EXIT_FAILURE; }
    int reuse = 1;
    if (setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        perror("setsockopt"); close(serverSocket); return EXIT_FAILURE;
    }
    sockaddr_in serverAddress{};
    serverAddress.sin_family = AF_INET;
    serverAddress.sin_addr.s_addr = htonl(INADDR_ANY);
    serverAddress.sin_port = htons(port);
    if (bind(serverSocket, reinterpret_cast<sockaddr *>(&serverAddress), sizeof(serverAddress)) < 0 ||
        listen(serverSocket, 16) < 0) {
        perror("bind/listen"); close(serverSocket); return EXIT_FAILURE;
    }
    // Start workers detached so thread resources are reclaimed on return.
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) { close(serverSocket); return EXIT_FAILURE; }
    if (pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) != 0) {
        pthread_attr_destroy(&attributes); close(serverSocket); return EXIT_FAILURE;
    }
    std::cout << "TW-Mailer Pro listening on port " << port << std::endl;
    while (true) {
        sockaddr_in clientAddress{};
        socklen_t addressLength = sizeof(clientAddress);
        int fd = accept(serverSocket, reinterpret_cast<sockaddr *>(&clientAddress), &addressLength);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            perror("accept");
            // Detached workers use shared process state. Exit the process,
            // not C++ static destructors racing with live workers.
            close(serverSocket); _exit(EXIT_FAILURE);
        }
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &clientAddress.sin_addr, ip, sizeof(ip))) {
            close(fd); continue;
        }
        ClientArgs *args = nullptr;
        try { args = new ClientArgs{fd, ip}; }
        catch (...) { close(fd); continue; }
        pthread_t thread;
        if (pthread_create(&thread, &attributes, clientWorker, args) != 0) {
            std::cerr << "Could not create client thread.\n";
            delete args;
            close(fd);
        }
        // On success main must NOT close fd; the worker owns it now.
    }
}
