#pragma once
#include <cstdint>
#include <limits>
#include <string>

// Minimal .env loader. Values already present in the process environment win.
namespace env {

bool load_file(const std::string& path);
// Looks for .env in the cwd and up to two parent directories.
std::string load_nearest();
std::string get(const std::string& key, const std::string& def = "");
// Strict: throws std::runtime_error if the value is not an integer or is outside [min, max].
int64_t get_int(const std::string& key, int64_t def, int64_t min = std::numeric_limits<int32_t>::min(),
                int64_t max = std::numeric_limits<int32_t>::max());
uint64_t get_u64(const std::string& key, uint64_t def);

}  // namespace env
