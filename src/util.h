// Small helpers: encodings, crypto primitives (OpenSSL), strings, logging.
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

// Reference to j[key] if it is an object, else to a static empty object.
// (Safe to iterate with .items(), unlike a temporary from json::value()).
inline const json &jobj(const json &j, const std::string &key) {
  static const json empty = json::object();
  if (j.is_object()) {
    auto it = j.find(key);
    if (it != j.end() && it->is_object()) return *it;
  }
  return empty;
}

// Reference to j[key] if it is an array, else to a static empty array.
inline const json &jarr(const json &j, const std::string &key) {
  static const json empty = json::array();
  if (j.is_object()) {
    auto it = j.find(key);
    if (it != j.end() && it->is_array()) return *it;
  }
  return empty;
}

namespace util {

// ---- encodings ------------------------------------------------------------
std::string b64_encode(const std::string &bytes, bool pad = false);
// Accepts padded/unpadded, standard and url-safe alphabets, ignores whitespace.
// Throws std::runtime_error on invalid input.
std::string b64_decode(const std::string &s);
std::string b58_encode(const std::string &bytes);
std::string b58_decode(const std::string &s);  // throws on invalid chars
std::string url_encode(const std::string &s);
std::string hex(const std::string &bytes);

// ---- crypto primitives ----------------------------------------------------
std::string random_bytes(size_t n);
std::string random_id(size_t n);  // [A-Za-z0-9]
std::string sha256(const std::string &data);
std::string hmac_sha256(const std::string &key, const std::string &data);
std::string hkdf_sha256(const std::string &ikm, const std::string &salt,
                        const std::string &info, size_t len);
std::string aes256_ctr(const std::string &key, const std::string &iv,
                       const std::string &data);
std::string pbkdf2_sha512(const std::string &pass, const std::string &salt,
                          int iterations, size_t len);
bool const_eq(const std::string &a, const std::string &b);

// Matrix canonical JSON (sorted keys, no whitespace, UTF-8).
std::string canonical(const json &j);

// ---- strings / unicode ----------------------------------------------------
std::wstring to_wide(const std::string &utf8);  // invalid bytes -> U+FFFD
std::string to_utf8(const std::wstring &w);
std::string trim(const std::string &s);
std::string lower(std::string s);
std::vector<std::string> split_ws(const std::string &s, int max_parts = -1);
bool starts_with(const std::string &s, const std::string &p);
bool icontains(const std::string &hay, const std::string &needle);

// ---- time -----------------------------------------------------------------
int64_t now_ms();
std::string fmt_time(int64_t ms, const char *fmt);

// ---- misc -----------------------------------------------------------------
std::string data_dir(const std::string &profile);  // created with 0700
void log_open(const std::string &path);
void log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

// ---- files and external programs ----------------------------------------
// True if the session has a graphical display, so a browser can open next to the terminal.
bool graphical();
// Starts a program without a shell. `detached`: own session, no terminal (stdio to
// /dev/null); otherwise it inherits the terminal. Returns the pid, or -1 (errno set).
int spawn(const std::vector<std::string> &argv, bool detached);
// The command that opens URLs/files with the desktop's default application.
std::vector<std::string> opener(const std::string &target);
// XDG download directory (falls back to ~/Downloads, then $HOME).
std::string download_dir();
// Writes data to dir/name (name is sanitised, a number is added if the file exists).
// Returns the path. Throws on error.
std::string save_file(const std::string &dir, const std::string &name, const std::string &data);
// Heuristic: valid-looking text (no NUL bytes, few control characters).
bool looks_like_text(const std::string &data);

// "@user:server" -> "server"
std::string server_of(const std::string &mxid);
std::string localpart(const std::string &mxid);

}  // namespace util
