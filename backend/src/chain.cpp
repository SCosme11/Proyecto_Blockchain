#include "chain.h"

#include <charconv>
#include <algorithm>
#include <climits>
#include <map>
#include <set>
#include <sstream>

#include "crypto.h"

namespace chain {

const char* kTxVersion = "v1";
const char* kZeroHash = "0000000000000000000000000000000000000000000000000000000000000000";

std::string canonical(const TxFields& f) {
    std::ostringstream o;
    o << kTxVersion << '|' << f.work_item_id << '|' << f.work_hash << '|' << f.artifact_type << '|'
      << f.score << '|' << f.rules_hash << '|' << f.decision << '|' << f.comment_hash << '|'
      << f.auditor_fpr << '|' << f.timestamp_ms;
    return o.str();
}

bool parse_canonical(const std::string& s, TxFields& out) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : s) {
        if (c == '|') {
            parts.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    parts.push_back(cur);
    if (parts.size() != 10 || parts[0] != kTxVersion) return false;
    // Strict integers: the whole field must be digits (std::stoll would accept "12abc" or " 12").
    auto int_field = [](const std::string& f, int64_t& v) {
        if (f.empty() || f.size() > 19) return false;
        for (char c : f)
            if (c < '0' || c > '9') return false;
        auto r = std::from_chars(f.data(), f.data() + f.size(), v);
        return r.ec == std::errc() && r.ptr == f.data() + f.size();
    };
    if (!int_field(parts[1], out.work_item_id) || !int_field(parts[9], out.timestamp_ms)) return false;
    try {
        out.work_hash = parts[2];
        out.artifact_type = parts[3];
        out.score = parts[4];
        out.rules_hash = parts[5];
        out.decision = parts[6];
        out.comment_hash = parts[7];
        out.auditor_fpr = parts[8];
    } catch (...) {
        return false;
    }
    return true;
}

std::string tx_id(const std::string& canonical, const std::string& sig_hex) {
    return crypto::sha256_hex(canonical + "|" + sig_hex);
}

std::string merkle_root(const std::vector<std::string>& leaf_hex) {
    if (leaf_hex.empty()) return kZeroHash;
    std::vector<crypto::Bytes> level;
    for (const auto& h : leaf_hex) {
        crypto::Bytes b;
        if (!crypto::from_hex(h, b) || b.size() != 32) return "";  // malformed leaf: no root matches ""
        level.push_back(b);
    }
    while (level.size() > 1) {
        if (level.size() % 2) level.push_back(level.back());
        std::vector<crypto::Bytes> next;
        for (size_t i = 0; i < level.size(); i += 2) {
            crypto::Bytes cat = level[i];
            cat.insert(cat.end(), level[i + 1].begin(), level[i + 1].end());
            next.push_back(crypto::sha256d(cat.data(), cat.size()));
        }
        level.swap(next);
    }
    return crypto::to_hex(level[0]);
}

std::string canonical_header(const BlockHeader& h) {
    std::ostringstream o;
    o << "v1|" << h.height << '|' << h.prev_hash << '|' << h.merkle_root << '|' << h.timestamp_ms << '|'
      << h.proposer << '|' << h.nonce << '|' << h.difficulty_hex_zeros;
    return o.str();
}

std::string block_hash(const BlockHeader& h) {
    std::string data = canonical_header(h);
    return crypto::to_hex(crypto::sha256d(data.data(), data.size()));
}

bool meets_difficulty(const std::string& hash_hex, int hex_zeros) {
    if (hex_zeros <= 0) return true;
    if (static_cast<int>(hash_hex.size()) < hex_zeros) return false;
    return hash_hex.compare(0, hex_zeros, std::string(hex_zeros, '0')) == 0;
}

BlockHeader genesis_header() {
    BlockHeader g;
    g.height = 0;
    g.prev_hash = kZeroHash;
    g.merkle_root = kZeroHash;
    g.timestamp_ms = 1767225600000;  // 2026-01-01T00:00:00Z
    g.proposer = "genesis";
    return g;
}

std::string select_proposer(const std::vector<StakeEntry>& stakes, const std::string& prev_hash, int64_t height,
                            int attempt) {
    // 128-bit accumulation: stakes are bounded by the API, but a sum must never overflow (UB).
    __int128 total128 = 0;
    for (const auto& s : stakes) {
        if (s.stake <= 0) return "";  // every lottery ticket must be a positive bet
        total128 += s.stake;
    }
    if (stakes.empty() || total128 > INT64_MAX) return "";
    int64_t total = static_cast<int64_t>(total128);

    std::ostringstream seed_in;
    seed_in << prev_hash << '|' << height << '|' << attempt;
    std::string seed_str = seed_in.str();
    crypto::Bytes digest = crypto::sha256(seed_str.data(), seed_str.size());
    uint64_t seed = 0;
    for (int i = 0; i < 8; ++i) seed = (seed << 8) | digest[i];
    uint64_t point = seed % static_cast<uint64_t>(total);

    int64_t acc = 0;
    for (const auto& s : stakes) {
        acc += s.stake;
        if (point < static_cast<uint64_t>(acc)) return s.name;
    }
    return stakes.back().name;  // rounding fallback, should not be reached
}

int64_t quorum_threshold(int64_t total_stake) {
    // ceil(2 * total / 3) without floating point (128-bit so 2*total cannot overflow).
    return static_cast<int64_t>((static_cast<__int128>(total_stake) * 2 + 2) / 3);
}

std::vector<std::string> check_vote_set(const std::vector<StakeEntry>& snapshot, const std::vector<VoteStake>& votes,
                                        int64_t total_stake, int64_t quorum_stake) {
    std::vector<std::string> errs;
    std::map<std::string, int64_t> table;
    __int128 snapshot_total = 0;
    if (snapshot.empty()) errs.push_back("the round's stake snapshot is empty");
    for (const auto& e : snapshot) {
        if (e.stake <= 0) errs.push_back("snapshot entry '" + e.name + "' has a non-positive stake");
        if (!table.emplace(e.name, e.stake).second) errs.push_back("snapshot lists '" + e.name + "' more than once");
        snapshot_total += e.stake;
    }
    if (total_stake <= 0) errs.push_back("total_stake must be positive");
    if (static_cast<__int128>(total_stake) != snapshot_total)
        errs.push_back("total_stake " + std::to_string(total_stake) + " does not match the round's stake snapshot");

    std::set<std::string> seen;
    __int128 sum = 0;  // only valid, first votes count towards the quorum
    for (const auto& v : votes) {
        auto it = table.find(v.name);
        bool ok = true;
        if (it == table.end()) {
            errs.push_back("vote from '" + v.name + "', who is not a validator of this round");
            ok = false;
        } else if (v.stake != it->second) {
            errs.push_back("vote of '" + v.name + "' claims stake " + std::to_string(v.stake) +
                           " but the round snapshot says " + std::to_string(it->second));
            ok = false;
        }
        if (!seen.insert(v.name).second) {
            errs.push_back("'" + v.name + "' voted more than once");
            ok = false;
        }
        if (ok) sum += v.stake;
    }
    if (sum != static_cast<__int128>(quorum_stake)) errs.push_back("quorum_stake does not match the sum of valid votes");
    if (quorum_stake < quorum_threshold(total_stake))
        errs.push_back("quorum not reached: " + std::to_string(quorum_stake) + "/" + std::to_string(total_stake) +
                       " stake signed");
    return errs;
}

std::string snapshot_root(const std::vector<StakeEntry>& snapshot) {
    if (snapshot.empty()) return "";
    std::vector<std::pair<std::string, int64_t>> rows;
    for (const auto& e : snapshot) rows.emplace_back(e.name, e.stake);
    std::sort(rows.begin(), rows.end());
    std::ostringstream o;
    for (const auto& [name, stake] : rows) o << name << ':' << stake << ';';
    return crypto::sha256_hex(o.str());
}

std::string proposal_message(const std::string& block_hash, const std::string& mode, const std::string& snap_root,
                             int attempt, int64_t total_stake) {
    std::ostringstream o;
    o << "propose|v1|" << block_hash << '|' << mode << '|' << snap_root << '|' << attempt << '|' << total_stake;
    return o.str();
}

std::string vote_message(const std::string& block_hash, const std::string& validator, int64_t stake,
                         const std::string& snap_root, int attempt, int64_t total_stake) {
    std::ostringstream o;
    o << "vote|v1|" << block_hash << '|' << validator << '|' << stake << '|' << snap_root << '|' << attempt << '|'
      << total_stake;
    return o.str();
}

}  // namespace chain
