// AI Agent Accountability Ledger — C++ node.
// Loads .env, connects to Postgres (creating the database if needed), applies the schema,
// ensures the genesis block, then serves the REST/SSE API (and the built frontend, if present).
#define CPPHTTPLIB_THREAD_POOL_COUNT 32
#include <httplib.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#else
#include <csignal>
#include <termios.h>
#include <unistd.h>
#endif

#include "api.h"
#include "chain.h"
#include "env.h"

static void connect_or_create(Db& db) {
    try {
        db.connect(Db::conninfo_from_env());
        return;
    } catch (const DbError& first) {
        // The server's error text is localized ("does not exist" / "no existe" / ...), so don't
        // match on it: ask the maintenance DB whether the target exists instead.
        std::string name = env::get("PGDATABASE", "ai_ledger");
        Db admin;
        std::string ci = Db::conninfo_from_env();
        std::string target = "dbname='" + name + "'";
        auto pos = ci.find(target);
        if (pos != std::string::npos) ci.replace(pos, target.size(), "dbname='postgres'");
        try {
            admin.connect(ci);
        } catch (const DbError&) {
            throw first;  // server unreachable / bad credentials: report the original error
        }
        if (admin.exec("SELECT 1 FROM pg_database WHERE datname = $1", {name}).rows() > 0) throw first;
        std::cout << "database '" << name << "' not found, creating it..." << std::endl;
        std::string quoted = "\"";
        for (char c : name) quoted += (c == '"') ? std::string("\"\"") : std::string(1, c);
        admin.exec("CREATE DATABASE " + quoted + "\"");
    }
    db.connect(Db::conninfo_from_env());
}

#ifndef _WIN32
// Ctrl+C while echo is off must not leave the user's terminal without echo.
static termios g_saved_termios{};
static void restore_echo_and_exit(int) {
    tcsetattr(STDIN_FILENO, TCSANOW, &g_saved_termios);
    _exit(130);
}
#endif

// Reads a line from the terminal without echoing it (the passphrase must never appear on screen
// or in shell history). Falls back to a plain line read when stdin is not a terminal (piped).
static std::string read_secret(const char* prompt) {
    std::string out;
#ifdef _WIN32
    if (_isatty(_fileno(stdin))) {
        std::cout << prompt << std::flush;
        for (int c; (c = _getch()) != '\r' && c != '\n' && c != EOF;) {
            if (c == '\b') {
                if (!out.empty()) out.pop_back();
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
        std::cout << std::endl;
        return out;
    }
#else
    if (isatty(STDIN_FILENO)) {
        std::cout << prompt << std::flush;
        termios old{};
        tcgetattr(STDIN_FILENO, &old);
        g_saved_termios = old;
        auto prev_int = std::signal(SIGINT, restore_echo_and_exit);
        auto prev_term = std::signal(SIGTERM, restore_echo_and_exit);
        termios noecho = old;
        noecho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
        std::getline(std::cin, out);
        tcsetattr(STDIN_FILENO, TCSANOW, &old);
        std::signal(SIGINT, prev_int);
        std::signal(SIGTERM, prev_term);
        std::cout << std::endl;
        return out;
    }
#endif
    std::getline(std::cin, out);
    return out;
}

// Passphrase that protects the nodes' private keys at rest (see crypto::seal_secret). Taken from
// NODE_KEY_PASSPHRASE (environment or .env) or asked interactively; never logged or stored.
// When it is typed for a database with no keys yet, it is asked twice: a typo would otherwise
// become the passphrase the keys are sealed with, and they could never be opened again.
static std::string node_key_passphrase(bool first_setup) {
    std::string p = env::get("NODE_KEY_PASSPHRASE");
    if (p.empty()) {
        p = read_secret("  NODE_KEY_PASSPHRASE (protects the node private keys): ");
        if (first_setup && !p.empty()) {
            std::string again = read_secret("  repeat NODE_KEY_PASSPHRASE: ");
            bool same = again == p;
            std::fill(again.begin(), again.end(), '\0');
            if (!same) {
                std::fill(p.begin(), p.end(), '\0');
                std::cerr << "error: the two passphrases do not match" << std::endl;
                std::exit(1);
            }
        }
    }
#ifdef _WIN32
    _putenv_s("NODE_KEY_PASSPHRASE", "");
#else
    unsetenv("NODE_KEY_PASSPHRASE");  // don't leave it in the environment of child processes
#endif
    return p;
}

constexpr size_t kMinPassphraseLen = 12;

int main() {
    std::string env_file = env::load_nearest();
    std::cout << "AI Agent Ledger node\n  env file: " << (env_file.empty() ? "(none, using process env)" : env_file)
              << std::endl;

    RulesEngine rules;
    std::string err;
    std::string rules_path = env::get("RULES_PATH", "rules/confidence_rules.json");
    if (!rules.load(rules_path, err)) {
        std::cerr << "error: " << err << "\n  (run the server from the backend/ directory)" << std::endl;
        return 1;
    }
    std::cout << "  rules: " << rules.version() << " (" << rules.hash().substr(0, 16) << "...)" << std::endl;

    Db db;
    try {
        connect_or_create(db);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n  check PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE in .env"
                  << std::endl;
        return 1;
    }

    Ledger ledger(db);
    try {
        ledger.apply_schema(env::get("SCHEMA_PATH", "../db/schema.sql"));
        ledger.ensure_genesis();
        std::cout << "  chain height: " << ledger.tip().header.height << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "error initialising schema: " << e.what() << std::endl;
        return 1;
    }

    // Private-key safeguard: node keys are only ever stored encrypted; decrypt them into memory.
    {
        bool first_setup = db.exec("SELECT 1 FROM nodes LIMIT 1").rows() == 0;
        std::string pass = node_key_passphrase(first_setup);
        if (pass.size() < kMinPassphraseLen) {
            std::cerr << "error: NODE_KEY_PASSPHRASE must be at least " << kMinPassphraseLen
                      << " characters (set it in .env or type it when asked)" << std::endl;
            return 1;
        }
        try {
            ledger.unlock_node_keys(pass);
        } catch (const std::exception& e) {
            std::cerr << "error: " << e.what() << std::endl;
            return 1;
        }
        std::fill(pass.begin(), pass.end(), '\0');
        std::cout << "  node keys: decrypted into memory (stored encrypted, scrypt + AES-256-GCM)" << std::endl;
    }

    // Every numeric setting is read ONCE, range-checked, and shared (the API and the coordinator
    // must agree on, e.g., MAX_TX_PER_BLOCK). A bad value stops the server with a clear message.
    struct Settings {
        int64_t initial_stake, block_reward, max_tx, tx_value, pos_reward, phase_delay_ms, skew_s, port;
        uint64_t seed;
        std::string host;
    } cfg;
    try {
        cfg.initial_stake = env::get_int("INITIAL_STAKE", 100, 1, chain::kMaxStake);
        cfg.block_reward = env::get_int("BLOCK_REWARD", 10, 0, 1000000);
        cfg.max_tx = env::get_int("MAX_TX_PER_BLOCK", 10, 1, 1000);
        cfg.tx_value = env::get_int("TX_VALUE", 10, 0, 1000000);
        cfg.pos_reward = env::get_int("POS_REWARD", 5, 0, 1000000);
        cfg.phase_delay_ms = env::get_int("PHASE_DELAY_MS", 250, 0, 10000);
        cfg.skew_s = env::get_int("TIMESTAMP_SKEW_SECONDS", 300, 1, 86400);
        cfg.port = env::get_int("SERVER_PORT", 8080, 1, 65535);
        cfg.seed = env::get_u64("SEED", 0);
        cfg.host = env::get("SERVER_HOST", "127.0.0.1");
    } catch (const std::exception& e) {
        std::cerr << "error: invalid configuration: " << e.what() << std::endl;
        return 1;
    }

    NodeNetwork network;
    ledger.block_reward = cfg.block_reward;
    ledger.release_all_locks();  // a crash mid-round must not leave stake locked forever
    ConsensusCoordinator::Config ccfg;
    ccfg.max_tx_per_block = static_cast<int>(cfg.max_tx);
    ccfg.initial_stake = cfg.initial_stake;
    ccfg.tx_value = cfg.tx_value;
    ccfg.pos_reward = cfg.pos_reward;
    ccfg.phase_delay_ms = static_cast<int>(cfg.phase_delay_ms);
    ccfg.default_seed = cfg.seed;
    ConsensusCoordinator consensus(ledger, db, network, ccfg);
    AppContext ctx{db,
                   ledger,
                   consensus,
                   network,
                   rules,
                   cfg.initial_stake,
                   static_cast<int>(cfg.max_tx),
                   cfg.skew_s * 1000,
                   ledger.block_reward,
                   ccfg.pos_reward,
                   ccfg.tx_value,
                   cfg.host};

    httplib::Server svr;
    svr.set_payload_max_length(25 * 1024 * 1024);
    register_routes(svr, ctx);

    std::string dist = env::get("FRONTEND_DIST", "../frontend/dist");
    if (std::filesystem::exists(dist) && svr.set_mount_point("/", dist))
        std::cout << "  serving frontend from " << dist << std::endl;

    const std::string& host = cfg.host;
    int port = static_cast<int>(cfg.port);
    std::cout << "  listening on http://" << host << ":" << port << std::endl;
    if (!svr.listen(host, port)) {
        std::cerr << "error: could not bind " << host << ":" << port << std::endl;
        return 1;
    }
    return 0;
}
