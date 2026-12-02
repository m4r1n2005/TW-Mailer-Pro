#include "twmailer-common.hpp"
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

namespace {
bool readConsoleLine(const std::string &prompt, std::string &value)
{
    std::cout << prompt << std::flush;
    return static_cast<bool>(std::getline(std::cin, value));
}
bool readUsername(const std::string &prompt, std::string &username)
{
    while (readConsoleLine(prompt, username)) {
        if (isValidUsername(username)) return true;
        std::cout << "Use 1-8 lowercase letters or digits.\n";
    }
    return false;
}
bool readNumber(std::string &text)
{
    while (readConsoleLine("Message number: ", text)) {
        std::uint64_t number;
        if (parseUnsignedNumber(text, number) && number > 0) return true;
        std::cout << "Enter a positive message number.\n";
    }
    return false;
}
bool readPassword(std::string &password)
{
    std::cout << "Password: " << std::flush;
    // Hide input on a real terminal, but also allow redirected test input.
    termios original{};
    bool hidden = false;
    if (tcgetattr(STDIN_FILENO, &original) == 0) {
        termios changed = original;
        changed.c_lflag &= ~ECHO;
        hidden = tcsetattr(STDIN_FILENO, TCSANOW, &changed) == 0;
    }
    bool okay = static_cast<bool>(std::getline(std::cin, password));
    if (hidden) { tcsetattr(STDIN_FILENO, TCSANOW, &original); std::cout << '\n'; }
    return okay;
}

bool readStatus(Connection &connection, bool &success)
{
    std::string response;
    if (!readLine(connection, response)) return false;
    if (response != "OK" && response != "ERR") return false;
    success = response == "OK";
    std::cout << response << '\n';
    return true;
}

bool clientLogin(Connection &connection, bool &authenticated)
{
    std::string username, password;
    if (!readUsername("Username: ", username) || !readPassword(password)) return false;
    if (!sendLine(connection.fd, "LOGIN") || !sendLine(connection.fd, username) ||
        !sendLine(connection.fd, password)) return false;
    return readStatus(connection, authenticated);
}

bool clientSend(Connection &connection)
{
    std::string receiver, subject, body, line;
    if (!readUsername("Receiver: ", receiver)) return false;
    do {
        if (!readConsoleLine("Subject: ", subject)) return false;
        if (isValidSubject(subject)) break;
        std::cout << "Maximum subject length is 80 characters.\n";
    } while (true);
    std::cout << "Message (finish with a single dot on its own line):\n";
    while (std::getline(std::cin, line)) {
        if (line == ".") break;
        body += line + '\n';
    }
    if (line != ".") return false;
    if (!sendLine(connection.fd, "SEND") || !sendLine(connection.fd, receiver) ||
        !sendLine(connection.fd, subject) || !sendBody(connection.fd, body)) return false;
    bool success;
    return readStatus(connection, success);
}

bool clientList(Connection &connection)
{
    std::string text;
    std::uint64_t count;
    if (!sendLine(connection.fd, "LIST") || !readLine(connection, text) ||
        !parseUnsignedNumber(text, count)) return false;
    std::cout << "Messages: " << count << '\n';
    for (std::uint64_t i = 0; i < count; ++i) {
        if (!readLine(connection, text)) return false;
        std::cout << i + 1 << ": " << text << '\n';
    }
    return true;
}

bool clientRead(Connection &connection)
{
    std::string number;
    bool success;
    if (!readNumber(number) || !sendLine(connection.fd, "READ") ||
        !sendLine(connection.fd, number) || !readStatus(connection, success)) return false;
    if (!success) return true;
    Message message;
    if (!readLine(connection, message.sender) || !readLine(connection, message.receiver) ||
        !readLine(connection, message.subject) || !readBody(connection, message.body)) return false;
    std::cout << "Sender: " << message.sender << '\n' << "Receiver: " << message.receiver
              << '\n' << "Subject: " << message.subject << '\n' << "Message:\n" << message.body;
    return true;
}

bool clientDelete(Connection &connection)
{
    std::string number;
    bool success;
    return readNumber(number) && sendLine(connection.fd, "DEL") &&
           sendLine(connection.fd, number) && readStatus(connection, success);
}

int connectToServer(const char *ip, unsigned short port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &address.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0) {
        close(fd); return -1;
    }
    return fd;
}
}

int main(int argc, char *argv[])
{
    unsigned short port;
    if (argc != 3 || !parsePort(argv[2], port)) {
        std::cerr << "Usage: ./twmailer-client <ip> <port>\n";
        return EXIT_FAILURE;
    }
    int fd = connectToServer(argv[1], port);
    if (fd < 0) { std::cerr << "Could not connect to server. Use an IPv4 address.\n"; return EXIT_FAILURE; }
    Connection connection{fd, ""};
    bool authenticated = false;
    std::cout << "Connected to TW-Mailer Pro. Use LOGIN or QUIT.\n";
    std::string command;
    while (readConsoleLine("twmailer> ", command)) {
        for (char &c : command) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        bool okay = true;
        if (command == "QUIT") break;
        if (command == "LOGIN") {
            if (authenticated) std::cout << "Already logged in. Use QUIT to end the session.\n";
            else {
                okay = clientLogin(connection, authenticated);
                if (authenticated) std::cout << "Commands: SEND, LIST, READ, DEL, QUIT\n";
            }
        } else if (!authenticated) std::cout << "Please LOGIN first.\n";
        else if (command == "SEND") okay = clientSend(connection);
        else if (command == "LIST") okay = clientList(connection);
        else if (command == "READ") okay = clientRead(connection);
        else if (command == "DEL") okay = clientDelete(connection);
        else std::cout << "Unknown command.\n";
        if (!okay) { std::cerr << "Input ended, connection lost or protocol error.\n"; close(fd); return EXIT_FAILURE; }
    }
    sendLine(fd, "QUIT");
    close(fd);
    return EXIT_SUCCESS;
}
