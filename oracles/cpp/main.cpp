#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aegis_oracle {

using Bytes32 = std::array<uint8_t, 32>;

static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return (n == 0) ? x : ((x << n) | (x >> (64 - n)));
}

Bytes32 keccak256(const uint8_t* data, size_t len) {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned RHO[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static constexpr unsigned PI[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };
    constexpr size_t rate = 136; // 1088 bits for Keccak-256
    uint64_t state[25]{};

    auto keccak_f = [&]() {
        for (int round = 0; round < 24; ++round) {
            uint64_t c[5], d[5];
            for (int x = 0; x < 5; ++x)
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            for (int x = 0; x < 5; ++x)
                d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
            for (int i = 0; i < 25; ++i)
                state[i] ^= d[i % 5];

            uint64_t cur = state[1];
            for (int i = 0; i < 24; ++i) {
                unsigned j = PI[i];
                uint64_t tmp = state[j];
                state[j] = rotl64(cur, RHO[i]);
                cur = tmp;
            }
            for (int y = 0; y < 25; y += 5) {
                uint64_t t[5];
                for (int x = 0; x < 5; ++x) t[x] = state[y + x];
                for (int x = 0; x < 5; ++x)
                    state[y + x] = t[x] ^ ((~t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
            state[0] ^= RC[round];
        }
    };

    auto absorb_block = [&](const uint8_t* blk) {
        for (size_t i = 0; i < rate / 8; ++i) {
            uint64_t w = 0;
            for (size_t b = 0; b < 8; ++b) w |= static_cast<uint64_t>(blk[i * 8 + b]) << (8 * b);
            state[i] ^= w;
        }
        keccak_f();
    };

    size_t offset = 0;
    while (len - offset >= rate) {
        absorb_block(data + offset);
        offset += rate;
    }
    uint8_t pad[rate]{};
    size_t rem = len - offset;
    if (rem > 0) std::memcpy(pad, data + offset, rem);
    pad[rem] ^= 0x01; // Ethereum Keccak-256 domain separator
    pad[rate - 1] ^= 0x80;
    absorb_block(pad);

    Bytes32 out{};
    for (size_t i = 0; i < 4; ++i) {
        uint64_t w = state[i];
        for (size_t b = 0; b < 8; ++b) out[i * 8 + b] = static_cast<uint8_t>((w >> (8 * b)) & 0xff);
    }
    return out;
}

Bytes32 keccak256(std::string_view s) {
    return keccak256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

Bytes32 keccak256(const std::vector<uint8_t>& v) {
    return keccak256(v.data(), v.size());
}

uint8_t hex_val(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    throw std::runtime_error("invalid hex char");
}

std::vector<uint8_t> decode_hex(std::string_view s) {
    if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
    if (s.size() % 2 != 0) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<uint8_t>((hex_val(s[2 * i]) << 4) | hex_val(s[2 * i + 1]));
    return out;
}

template <size_t N>
std::array<uint8_t, N> decode_hex_fixed(std::string_view s) {
    auto v = decode_hex(s);
    if (v.size() != N) throw std::runtime_error("unexpected hex byte length");
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), v.data(), N);
    return out;
}

std::string encode_hex(const uint8_t* p, size_t n) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out = "0x";
    out.reserve(2 + n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(HEX[(p[i] >> 4) & 0xf]);
        out.push_back(HEX[p[i] & 0xf]);
    }
    return out;
}

struct ArgConstraint {
    uint8_t index{};
    uint8_t op{};
    Bytes32 operand{};
    Bytes32 operand2{};
};

struct Rule {
    std::array<uint8_t, 20> target{};
    std::array<uint8_t, 4> selector{};
    std::array<uint8_t, 16> max_value{}; // uint128 BE
    uint16_t flags{};
    uint8_t words{};
    uint8_t outflow_kind{};
    uint8_t amount_arg{};
    std::vector<ArgConstraint> args;
};

void push_u256_u64(std::vector<uint8_t>& buf, uint64_t v) {
    for (int i = 0; i < 24; ++i) buf.push_back(0);
    for (int i = 7; i >= 0; --i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

void push_bytes32(std::vector<uint8_t>& buf, const Bytes32& b) {
    buf.insert(buf.end(), b.begin(), b.end());
}

Bytes32 hash_arg(const ArgConstraint& a) {
    static const Bytes32 ARG_TYPEHASH =
        keccak256("ArgConstraint(uint8 index,uint8 op,bytes32 operand,bytes32 operand2)");
    std::vector<uint8_t> enc;
    enc.reserve(160);
    push_bytes32(enc, ARG_TYPEHASH);
    push_u256_u64(enc, a.index);
    push_u256_u64(enc, a.op);
    push_bytes32(enc, a.operand);
    push_bytes32(enc, a.operand2);
    return keccak256(enc);
}

Bytes32 hash_rule(const Rule& r) {
    static const Bytes32 RULE_TYPEHASH = keccak256(
        "Rule(address target,bytes4 selector,uint128 maxValue,uint16 flags,uint8 words,uint8 outflowKind,uint8 amountArg,bytes32 argsHash)");
    std::vector<uint8_t> args_enc;
    args_enc.reserve(64 + r.args.size() * 32);
    push_u256_u64(args_enc, 32); // offset for bytes32[]
    push_u256_u64(args_enc, r.args.size());
    for (const auto& a : r.args) push_bytes32(args_enc, hash_arg(a));
    Bytes32 args_hash = keccak256(args_enc);

    std::vector<uint8_t> enc;
    enc.reserve(288);
    push_bytes32(enc, RULE_TYPEHASH);
    for (int i = 0; i < 12; ++i) enc.push_back(0);
    enc.insert(enc.end(), r.target.begin(), r.target.end());
    enc.insert(enc.end(), r.selector.begin(), r.selector.end());
    for (int i = 0; i < 28; ++i) enc.push_back(0); // bytes4 right-padded
    for (int i = 0; i < 16; ++i) enc.push_back(0);
    enc.insert(enc.end(), r.max_value.begin(), r.max_value.end());
    push_u256_u64(enc, r.flags);
    push_u256_u64(enc, r.words);
    push_u256_u64(enc, r.outflow_kind);
    push_u256_u64(enc, r.amount_arg);
    push_bytes32(enc, args_hash);
    return keccak256(enc);
}

Bytes32 leaf_from_rule_hash(const Bytes32& rh) {
    return keccak256(rh.data(), rh.size());
}

Bytes32 hash_pair(const Bytes32& a, const Bytes32& b) {
    std::array<uint8_t, 64> buf{};
    if (a <= b) {
        std::memcpy(buf.data(), a.data(), 32);
        std::memcpy(buf.data() + 32, b.data(), 32);
    } else {
        std::memcpy(buf.data(), b.data(), 32);
        std::memcpy(buf.data() + 32, a.data(), 32);
    }
    return keccak256(buf.data(), buf.size());
}

struct MerkleResult {
    Bytes32 merkle_root{};
    Bytes32 policy_root{};
    std::vector<Bytes32> rule_hashes;
    std::vector<Bytes32> leaves;
    std::vector<std::vector<Bytes32>> proofs; // indexed by original rule order
};

MerkleResult build_policy(const std::vector<Rule>& rules, uint8_t version) {
    if (rules.empty()) throw std::runtime_error("empty rule list");
    MerkleResult res;
    res.rule_hashes.reserve(rules.size());
    res.leaves.reserve(rules.size());
    std::vector<std::pair<Bytes32, size_t>> sorted;
    sorted.reserve(rules.size());
    for (size_t i = 0; i < rules.size(); ++i) {
        auto rh = hash_rule(rules[i]);
        auto lf = leaf_from_rule_hash(rh);
        res.rule_hashes.push_back(rh);
        res.leaves.push_back(lf);
        sorted.emplace_back(lf, i);
    }
    std::sort(sorted.begin(), sorted.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
    for (size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i].first == sorted[i - 1].first) throw std::runtime_error("duplicate rule leaf");
    }

    res.proofs.resize(rules.size());
    struct Node {
        Bytes32 hash;
        std::vector<size_t> orig_indices;
    };
    std::vector<Node> level;
    level.reserve(sorted.size());
    for (const auto& [lf, idx] : sorted) level.push_back({lf, {idx}});

    while (level.size() > 1) {
        std::vector<Node> next;
        for (size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 < level.size()) {
                for (size_t idx : level[i].orig_indices) res.proofs[idx].push_back(level[i + 1].hash);
                for (size_t idx : level[i + 1].orig_indices) res.proofs[idx].push_back(level[i].hash);
                auto combined = level[i].orig_indices;
                combined.insert(combined.end(), level[i + 1].orig_indices.begin(), level[i + 1].orig_indices.end());
                next.push_back({hash_pair(level[i].hash, level[i + 1].hash), std::move(combined)});
            } else {
                next.push_back(std::move(level[i]));
            }
        }
        level = std::move(next);
    }
    res.merkle_root = level[0].hash;

    static const Bytes32 POLICY_DOMAIN =
        keccak256("AegisPolicy(bytes32 merkleRoot,uint256 ruleCount,uint8 policyVersion)");
    std::vector<uint8_t> enc;
    enc.reserve(128);
    push_bytes32(enc, POLICY_DOMAIN);
    push_bytes32(enc, res.merkle_root);
    push_u256_u64(enc, rules.size());
    push_u256_u64(enc, version);
    res.policy_root = keccak256(enc);
    return res;
}

// Minimal strict JSON parser for the flat oracle request schema
struct JsonParser {
    std::string_view s;
    size_t pos = 0;

    void skip_ws() {
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
    }
    char peek() {
        skip_ws();
        if (pos >= s.size()) throw std::runtime_error("unexpected EOF");
        return s[pos];
    }
    void expect(char c) {
        if (peek() != c) throw std::runtime_error(std::string("expected ") + c);
        ++pos;
    }
    std::string parse_string() {
        expect('"');
        std::string out;
        while (pos < s.size() && s[pos] != '"') {
            if (s[pos] == '\\') {
                ++pos;
                if (pos >= s.size()) throw std::runtime_error("bad escape");
                out.push_back(s[pos++]);
            } else {
                out.push_back(s[pos++]);
            }
        }
        expect('"');
        return out;
    }
    uint64_t parse_u64() {
        skip_ws();
        if (pos < s.size() && s[pos] == '"') {
            auto str = parse_string();
            return std::stoull(str);
        }
        size_t start = pos;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
        if (start == pos) throw std::runtime_error("expected uint");
        return std::stoull(std::string(s.substr(start, pos - start)));
    }
    std::array<uint8_t, 16> parse_u128_be() {
        skip_ws();
        std::string str = (s[pos] == '"') ? parse_string() : [&]() {
            size_t start = pos;
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
            return std::string(s.substr(start, pos - start));
        }();
        if (str.starts_with("0x") || str.starts_with("0X")) {
            auto v = decode_hex(str);
            if (v.size() > 16) throw std::runtime_error("u128 overflow");
            std::array<uint8_t, 16> out{};
            std::memcpy(out.data() + (16 - v.size()), v.data(), v.size());
            return out;
        }
        std::array<uint8_t, 16> val{};
        for (char c : str) {
            if (!std::isdigit(static_cast<unsigned char>(c))) throw std::runtime_error("bad u128 decimal");
            uint32_t carry = static_cast<uint32_t>(c - '0');
            for (int i = 15; i >= 0; --i) {
                uint32_t cur = static_cast<uint32_t>(val[i]) * 10U + carry;
                val[i] = static_cast<uint8_t>(cur & 0xff);
                carry = cur >> 8;
            }
            if (carry != 0) throw std::runtime_error("u128 decimal overflow");
        }
        return val;
    }
};

ArgConstraint parse_arg(JsonParser& p) {
    ArgConstraint a;
    p.expect('{');
    bool first = true;
    while (p.peek() != '}') {
        if (!first) p.expect(',');
        first = false;
        auto k = p.parse_string();
        p.expect(':');
        if (k == "index") a.index = static_cast<uint8_t>(p.parse_u64());
        else if (k == "op") a.op = static_cast<uint8_t>(p.parse_u64());
        else if (k == "operand") a.operand = decode_hex_fixed<32>(p.parse_string());
        else if (k == "operand2") a.operand2 = decode_hex_fixed<32>(p.parse_string());
        else throw std::runtime_error("unknown arg key: " + k);
    }
    p.expect('}');
    return a;
}

Rule parse_rule(JsonParser& p) {
    Rule r;
    p.expect('{');
    bool first = true;
    while (p.peek() != '}') {
        if (!first) p.expect(',');
        first = false;
        auto k = p.parse_string();
        p.expect(':');
        if (k == "target") r.target = decode_hex_fixed<20>(p.parse_string());
        else if (k == "selector") r.selector = decode_hex_fixed<4>(p.parse_string());
        else if (k == "max_value" || k == "maxValue") r.max_value = p.parse_u128_be();
        else if (k == "flags") r.flags = static_cast<uint16_t>(p.parse_u64());
        else if (k == "words") r.words = static_cast<uint8_t>(p.parse_u64());
        else if (k == "outflow_kind" || k == "outflowKind") r.outflow_kind = static_cast<uint8_t>(p.parse_u64());
        else if (k == "amount_arg" || k == "amountArg") r.amount_arg = static_cast<uint8_t>(p.parse_u64());
        else if (k == "args") {
            p.expect('[');
            bool af = true;
            while (p.peek() != ']') {
                if (!af) p.expect(',');
                af = false;
                r.args.push_back(parse_arg(p));
            }
            p.expect(']');
        } else {
            throw std::runtime_error("unknown rule key: " + k);
        }
    }
    p.expect('}');
    return r;
}

std::string handle_line(std::string_view line) {
    JsonParser p{line};
    uint8_t version = 1;
    std::vector<Rule> rules;
    p.expect('{');
    bool first = true;
    while (p.peek() != '}') {
        if (!first) p.expect(',');
        first = false;
        auto k = p.parse_string();
        p.expect(':');
        if (k == "version") version = static_cast<uint8_t>(p.parse_u64());
        else if (k == "rules") {
            p.expect('[');
            bool rf = true;
            while (p.peek() != ']') {
                if (!rf) p.expect(',');
                rf = false;
                rules.push_back(parse_rule(p));
            }
            p.expect(']');
        } else {
            throw std::runtime_error("unknown request key: " + k);
        }
    }
    p.expect('}');
    auto res = build_policy(rules, version);

    std::ostringstream os;
    os << "{\"merkle_root\":\"" << encode_hex(res.merkle_root.data(), 32)
       << "\",\"policy_root\":\"" << encode_hex(res.policy_root.data(), 32)
       << "\",\"rule_hashes\":[";
    for (size_t i = 0; i < res.rule_hashes.size(); ++i) {
        if (i > 0) os << ',';
        os << '"' << encode_hex(res.rule_hashes[i].data(), 32) << '"';
    }
    os << "],\"leaves\":[";
    for (size_t i = 0; i < res.leaves.size(); ++i) {
        if (i > 0) os << ',';
        os << '"' << encode_hex(res.leaves[i].data(), 32) << '"';
    }
    os << "],\"proofs\":[";
    for (size_t i = 0; i < res.proofs.size(); ++i) {
        if (i > 0) os << ',';
        os << '[';
        for (size_t j = 0; j < res.proofs[i].size(); ++j) {
            if (j > 0) os << ',';
            os << '"' << encode_hex(res.proofs[i][j].data(), 32) << '"';
        }
        os << ']';
    }
    os << "]}";
    return os.str();
}

} // namespace aegis_oracle

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        try {
            std::cout << aegis_oracle::handle_line(line) << '\n' << std::flush;
        } catch (const std::exception& e) {
            std::cout << "{\"error\":\"" << e.what() << "\"}\n" << std::flush;
        }
    }
    return 0;
}
