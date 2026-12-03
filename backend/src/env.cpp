#include "env.h"

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <stdexcept>

namespace env {

static std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

static void set_if_absent(const std::string& k, const std::string& v) {
    if (std::getenv(k.c_str())) return;
#ifdef _WIN32
    _putenv_s(k.c_str(), v.c_str());
#else
    setenv(k.c_str(), v.c_str(), 0);
#endif
}

bool load_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));
        if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') &&
            val.find(val.front(), 1) != std::string::npos) {
            // Quoted: everything up to the closing quote (a trailing "# comment" is dropped).
            val = val.substr(1, val.find(val.front(), 1) - 1);
        } else {
            // Unquoted: " #" starts a comment, as in shells and docker-compose .env files.
            auto hash = val.find(" #");
            if (hash == std::string::npos) hash = val.find("\t#");
            if (hash != std::string::npos) val = trim(val.substr(0, hash));
        }
        set_if_absent(key, val);
    }
    return true;
}

std::string load_nearest() {
    for (const char* p : {".env", "../.env", "../../.env"}) {
        if (load_file(p)) return p;
    }
    return "";
}

std::string get(const std::string& key, const std::string& def) {
    const char* v = std::getenv(key.c_str());
    return (v && *v) ? std::string(v) : def;
}

// A typo in a numeric setting is an error, not a silent fallback to the default
// ("MAX_TX_PER_BLOCK=1O" must not quietly run with 10, "PHASE_DELAY_MS=-5" must not run at all).
int64_t get_int(const std::string& key, int64_t def, int64_t min, int64_t max) {
    std::string raw = get(key, "");
    int64_t v = def;
    if (!raw.empty()) {
        errno = 0;
        char* end = nullptr;
        long long parsed = std::strtoll(raw.c_str(), &end, 10);
        if (errno != 0 || end == raw.c_str() || *end != '\0')
            throw std::runtime_error(key + "='" + raw + "' is not an integer");
        v = parsed;
    }
    if (v < min || v > max)
        throw std::runtime_error(key + "=" + std::to_string(v) + " is out of range [" + std::to_string(min) + ", " +
                                 std::to_string(max) + "]");
    return v;
}

uint64_t get_u64(const std::string& key, uint64_t def) {
    std::string raw = get(key, "");
    if (raw.empty()) return def;
    errno = 0;
    char* end = nullptr;
    if (raw[0] == '-') throw std::runtime_error(key + "='" + raw + "' must not be negative");
    unsigned long long parsed = std::strtoull(raw.c_str(), &end, 10);
    if (errno != 0 || end == raw.c_str() || *end != '\0')
        throw std::runtime_error(key + "='" + raw + "' is not an unsigned integer");
    return parsed;
}

}  // namespace env
