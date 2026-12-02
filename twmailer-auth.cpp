#include "twmailer-auth.hpp"
#include "twmailer-common.hpp"
#include <arpa/inet.h>
#include <ctime>
#include <fstream>
#include <iostream>
#include <vector>

namespace fs = std::filesystem;
namespace {
struct Attempt { std::string username, ip; unsigned failures; };
struct Block { std::string ip; std::time_t expires; };
std::vector<Attempt> attempts;
std::vector<Block> blocks;
fs::path statePath;
pthread_mutex_t authMutex = PTHREAD_MUTEX_INITIALIZER;
bool stateHealthy = true;

bool validIp(const std::string &ip)
{
    in_addr address{};
    return inet_pton(AF_INET, ip.c_str(), &address) == 1;
}

// Called with authMutex held. Rename prevents a partially written state file.
bool saveState()
{
    fs::path temporary = statePath;
    temporary += ".tmp";
    std::ofstream out(temporary, std::ios::trunc);
    if (!out) return false;
    for (const Attempt &a : attempts)
        out << "ATTEMPT " << a.username << ' ' << a.ip << ' ' << a.failures << '\n';
    for (const Block &b : blocks)
        out << "BLOCK " << b.ip << ' ' << b.expires << '\n';
    out.close();
    if (!out) return false;
    std::error_code error;
    fs::rename(temporary, statePath, error);
    return !error;
}

void expireBlocks(std::time_t now)
{
    for (std::size_t i = 0; i < blocks.size();) {
        if (blocks[i].expires <= now) blocks.erase(blocks.begin() + i);
        else ++i;
    }
}

void clearAttempts(const std::string &ip, const std::string &username)
{
    for (std::size_t i = 0; i < attempts.size();) {
        if (attempts[i].ip == ip && (username.empty() || attempts[i].username == username))
            attempts.erase(attempts.begin() + i);
        else ++i;
    }
}
}

bool loadLoginState(const fs::path &spoolDirectory)
{
    statePath = spoolDirectory / "blacklist.txt";
    std::error_code error;
    bool exists = fs::exists(statePath, error);
    if (error) return false;
    if (!exists) return saveState();
    std::ifstream in(statePath);
    if (!in) return false;
    std::string type;
    while (in >> type) {
        if (type == "ATTEMPT") {
            Attempt a{};
            if (!(in >> a.username >> a.ip >> a.failures) || !isValidUsername(a.username) ||
                !validIp(a.ip) || a.failures < 1 || a.failures > 2) return false;
            attempts.push_back(a);
        } else if (type == "BLOCK") {
            Block b{};
            if (!(in >> b.ip >> b.expires) || !validIp(b.ip) || b.expires <= 0) return false;
            blocks.push_back(b);
        } else return false;
    }
    if (!in.eof() || in.bad()) return false;
    expireBlocks(std::time(nullptr));
    return saveState();
}

bool login(const std::string &username, const std::string &password, const std::string &ip)
{
    // Serialize the entire login transaction: no parallel attempts can slip
    // through between the blacklist check and failure-counter update.
    MutexGuard guard(authMutex);
    if (!stateHealthy) return false;
    expireBlocks(std::time(nullptr));
    for (const Block &b : blocks) {
        if (b.ip == ip) return false;
    }
    if (!isValidUsername(username)) return false;
    AuthResult result = checkLdapCredentials(username, password);
    if (result == AuthResult::Unavailable) return false;
    if (result == AuthResult::Valid) {
        clearAttempts(ip, username);
    } else {
        unsigned failures = 1;
        for (const Attempt &a : attempts) {
            if (a.ip == ip && a.username == username) { failures = a.failures + 1; break; }
        }
        clearAttempts(ip, username);
        if (failures >= 3) {
            clearAttempts(ip, "");
            blocks.push_back({ip, std::time(nullptr) + 60});
        } else {
            attempts.push_back({username, ip, failures});
        }
    }
    if (!saveState()) {
        // Do not allow logins if the security state cannot be persisted.
        stateHealthy = false;
        std::cerr << "Could not persist login state; login disabled until restart.\n";
        return false;
    }
    return result == AuthResult::Valid;
}
