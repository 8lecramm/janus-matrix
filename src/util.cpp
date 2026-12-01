#include "util.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <stdexcept>

extern char **environ;

namespace util {

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string b64_encode(const std::string &in, bool pad) {
  std::string out;
  out.reserve((in.size() + 2) / 3 * 4);
  size_t i = 0;
  const unsigned char *d = reinterpret_cast<const unsigned char *>(in.data());
  for (; i + 2 < in.size(); i += 3) {
    uint32_t v = (d[i] << 16) | (d[i + 1] << 8) | d[i + 2];
    out += B64[(v >> 18) & 63];
    out += B64[(v >> 12) & 63];
    out += B64[(v >> 6) & 63];
    out += B64[v & 63];
  }
  if (i + 1 == in.size()) {
    uint32_t v = d[i] << 16;
    out += B64[(v >> 18) & 63];
    out += B64[(v >> 12) & 63];
    if (pad) out += "==";
  } else if (i + 2 == in.size()) {
    uint32_t v = (d[i] << 16) | (d[i + 1] << 8);
    out += B64[(v >> 18) & 63];
    out += B64[(v >> 12) & 63];
    out += B64[(v >> 6) & 63];
    if (pad) out += "=";
  }
  return out;
}

std::string b64_decode(const std::string &s) {
  std::string out;
  uint32_t acc = 0;
  int bits = 0;
  for (char c : s) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '+' || c == '-') v = 62;
    else if (c == '/' || c == '_') v = 63;
    else if (c == '=' || c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    else throw std::runtime_error("invalid base64");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += static_cast<char>((acc >> bits) & 0xff);
    }
  }
  return out;
}

static const char B58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string b58_encode(const std::string &in) {
  std::vector<unsigned char> digits;  // base58 digits, little endian
  for (unsigned char c : in) {
    int carry = c;
    for (auto &d : digits) {
      carry += d << 8;
      d = carry % 58;
      carry /= 58;
    }
    while (carry) {
      digits.push_back(carry % 58);
      carry /= 58;
    }
  }
  std::string out;
  for (unsigned char c : in) {
    if (c) break;
    out += '1';
  }
  for (auto it = digits.rbegin(); it != digits.rend(); ++it) out += B58[*it];
  return out;
}

std::string b58_decode(const std::string &s) {
  std::vector<unsigned char> bytes;  // little endian
  size_t zeros = 0;
  bool leading = true;
  for (char c : s) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '-') continue;
    const char *p = strchr(B58, c);
    if (!p || !c) throw std::runtime_error("invalid character in recovery key");
    int carry = p - B58;
    if (leading && carry == 0) {
      zeros++;
      continue;
    }
    leading = false;
    for (auto &b : bytes) {
      carry += b * 58;
      b = carry & 0xff;
      carry >>= 8;
    }
    while (carry) {
      bytes.push_back(carry & 0xff);
      carry >>= 8;
    }
  }
  std::string out(zeros, '\0');
  for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) out += static_cast<char>(*it);
  return out;
}

std::string url_encode(const std::string &s) {
  static const char hexd[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) {
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out += c;
    } else {
      out += '%';
      out += hexd[c >> 4];
      out += hexd[c & 15];
    }
  }
  return out;
}

std::string hex(const std::string &bytes) {
  static const char hexd[] = "0123456789abcdef";
  std::string out;
  for (unsigned char c : bytes) {
    out += hexd[c >> 4];
    out += hexd[c & 15];
  }
  return out;
}

std::string random_bytes(size_t n) {
  std::string out(n, '\0');
  if (n && RAND_bytes(reinterpret_cast<unsigned char *>(&out[0]), (int)n) != 1)
    throw std::runtime_error("RAND_bytes failed");
  return out;
}

std::string random_id(size_t n) {
  static const char cs[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  std::string r = random_bytes(n), out;
  for (unsigned char c : r) out += cs[c % 62];
  return out;
}

std::string sha256(const std::string &data) {
  unsigned char md[32];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr);
  return std::string(reinterpret_cast<char *>(md), len);
}

std::string hmac_sha256(const std::string &key, const std::string &data) {
  unsigned char md[32];
  unsigned int len = 0;
  HMAC(EVP_sha256(), key.data(), (int)key.size(),
       reinterpret_cast<const unsigned char *>(data.data()), data.size(), md, &len);
  return std::string(reinterpret_cast<char *>(md), len);
}

std::string hkdf_sha256(const std::string &ikm, const std::string &salt,
                        const std::string &info, size_t len) {
  std::string out(len, '\0');
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  bool ok = ctx && EVP_PKEY_derive_init(ctx) > 0 &&
            EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
            EVP_PKEY_CTX_set1_hkdf_salt(
                ctx, reinterpret_cast<const unsigned char *>(salt.data()),
                (int)salt.size()) > 0 &&
            EVP_PKEY_CTX_set1_hkdf_key(
                ctx, reinterpret_cast<const unsigned char *>(ikm.data()),
                (int)ikm.size()) > 0 &&
            EVP_PKEY_CTX_add1_hkdf_info(
                ctx, reinterpret_cast<const unsigned char *>(info.data()),
                (int)info.size()) > 0;
  size_t outlen = len;
  if (ok) ok = EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char *>(&out[0]), &outlen) > 0;
  EVP_PKEY_CTX_free(ctx);
  if (!ok) throw std::runtime_error("HKDF failed");
  return out;
}

std::string aes256_ctr(const std::string &key, const std::string &iv,
                       const std::string &data) {
  if (key.size() != 32 || iv.size() != 16) throw std::runtime_error("bad AES key/iv size");
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  std::string out(data.size() + 16, '\0');
  int l1 = 0, l2 = 0;
  bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr,
                               reinterpret_cast<const unsigned char *>(key.data()),
                               reinterpret_cast<const unsigned char *>(iv.data())) == 1 &&
            EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(&out[0]), &l1,
                              reinterpret_cast<const unsigned char *>(data.data()),
                              (int)data.size()) == 1 &&
            EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(&out[l1]), &l2) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw std::runtime_error("AES-CTR failed");
  out.resize(l1 + l2);
  return out;
}

std::string pbkdf2_sha512(const std::string &pass, const std::string &salt,
                          int iterations, size_t len) {
  std::string out(len, '\0');
  if (PKCS5_PBKDF2_HMAC(pass.data(), (int)pass.size(),
                        reinterpret_cast<const unsigned char *>(salt.data()),
                        (int)salt.size(), iterations, EVP_sha512(), (int)len,
                        reinterpret_cast<unsigned char *>(&out[0])) != 1)
    throw std::runtime_error("PBKDF2 failed");
  return out;
}

bool const_eq(const std::string &a, const std::string &b) {
  return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string canonical(const json &j) {
  // nlohmann::json objects are std::map backed -> keys sorted by byte value,
  // which equals code point order for UTF-8. No whitespace with dump().
  return j.dump(-1, ' ', false, json::error_handler_t::replace);
}

// ---------------------------------------------------------------------------
std::wstring to_wide(const std::string &s) {
  std::wstring out;
  out.reserve(s.size());
  size_t i = 0;
  while (i < s.size()) {
    unsigned char c = s[i];
    uint32_t cp;
    int n;
    if (c < 0x80) { cp = c; n = 0; }
    else if ((c & 0xe0) == 0xc0) { cp = c & 0x1f; n = 1; }
    else if ((c & 0xf0) == 0xe0) { cp = c & 0x0f; n = 2; }
    else if ((c & 0xf8) == 0xf0) { cp = c & 0x07; n = 3; }
    else { out += L'�'; i++; continue; }
    bool bad = false;
    for (int k = 1; k <= n; k++) {
      if (i + k >= s.size() || (static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80) {
        bad = true;
        break;
      }
      cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3f);
    }
    if (bad) { out += L'�'; i++; continue; }
    out += static_cast<wchar_t>(cp);
    i += n + 1;
  }
  return out;
}

std::string to_utf8(const std::wstring &w) {
  std::string out;
  for (wchar_t wc : w) {
    uint32_t c = static_cast<uint32_t>(wc);
    if (c < 0x80) out += static_cast<char>(c);
    else if (c < 0x800) {
      out += static_cast<char>(0xc0 | (c >> 6));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
      out += static_cast<char>(0xe0 | (c >> 12));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (c >> 18));
      out += static_cast<char>(0x80 | ((c >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (c & 0x3f));
    }
  }
  return out;
}

std::string trim(const std::string &s) {
  size_t a = s.find_first_not_of(" \t\r\n");
  if (a == std::string::npos) return "";
  size_t b = s.find_last_not_of(" \t\r\n");
  return s.substr(a, b - a + 1);
}

std::string lower(std::string s) {
  for (auto &c : s) c = (char)tolower((unsigned char)c);
  return s;
}

std::vector<std::string> split_ws(const std::string &s, int max_parts) {
  std::vector<std::string> out;
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && isspace((unsigned char)s[i])) i++;
    if (i >= s.size()) break;
    if (max_parts > 0 && (int)out.size() == max_parts - 1) {
      out.push_back(trim(s.substr(i)));
      break;
    }
    size_t j = i;
    while (j < s.size() && !isspace((unsigned char)s[j])) j++;
    out.push_back(s.substr(i, j - i));
    i = j;
  }
  return out;
}

bool starts_with(const std::string &s, const std::string &p) {
  return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

bool icontains(const std::string &hay, const std::string &needle) {
  return lower(hay).find(lower(needle)) != std::string::npos;
}

int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string fmt_time(int64_t ms, const char *fmt) {
  time_t t = ms / 1000;
  struct tm tm;
  localtime_r(&t, &tm);
  char buf[64];
  strftime(buf, sizeof buf, fmt, &tm);
  return buf;
}

std::string data_dir(const std::string &profile) {
  std::string base;
  const char *x = getenv("XDG_DATA_HOME");
  if (x && *x) base = x;
  else {
    const char *h = getenv("HOME");
    base = std::string(h ? h : ".") + "/.local/share";
  }
  mkdir(base.c_str(), 0700);
  std::string p = base + "/janus";
  mkdir(p.c_str(), 0700);
  p += "/" + profile;
  mkdir(p.c_str(), 0700);
  chmod(p.c_str(), 0700);
  return p;
}

bool graphical() {
#ifdef __APPLE__
  return true;
#else
  const char *d = getenv("DISPLAY"), *w = getenv("WAYLAND_DISPLAY");
  return (d && *d) || (w && *w);
#endif
}

int spawn(const std::vector<std::string> &argv, bool detached) {
  if (argv.empty()) {
    errno = EINVAL;
    return -1;
  }
  std::vector<char *> args;
  for (auto &a : argv) args.push_back(const_cast<char *>(a.c_str()));
  args.push_back(nullptr);
  posix_spawn_file_actions_t fa;
  posix_spawnattr_t at;
  posix_spawn_file_actions_init(&fa);
  posix_spawnattr_init(&at);
  if (detached) {
    for (int fd = 0; fd <= 2; fd++)
      posix_spawn_file_actions_addopen(&fa, fd, "/dev/null", fd ? O_WRONLY : O_RDONLY, 0);
#ifdef POSIX_SPAWN_SETSID
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID);
#endif
  }
  pid_t pid;
  int rc = posix_spawnp(&pid, args[0], &fa, &at, args.data(), environ);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&at);
  if (rc != 0) {
    errno = rc;
    return -1;
  }
  return pid;
}

std::vector<std::string> opener(const std::string &target) {
#ifdef __APPLE__
  return {"open", target};
#else
  return {"xdg-open", target};
#endif
}

std::string download_dir() {
  const char *h = getenv("HOME");
  std::string home = h ? h : ".";
  struct stat st;
  const char *cfg = getenv("XDG_CONFIG_HOME");
  std::ifstream f((cfg && *cfg ? std::string(cfg) : home + "/.config") + "/user-dirs.dirs");
  std::string line;
  while (std::getline(f, line)) {
    if (!starts_with(line, "XDG_DOWNLOAD_DIR=")) continue;
    std::string v = line.substr(17);
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
    if (starts_with(v, "$HOME")) v = home + v.substr(5);
    if (stat(v.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) return v;
  }
  std::string d = home + "/Downloads";
  if (stat(d.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) return d;
  return home;
}

std::string save_file(const std::string &dir, const std::string &name, const std::string &data) {
  // The name comes from the sender: keep only the last path component, no control
  // characters, and no leading dots (hidden files, "..").
  std::string base = name.substr(name.find_last_of('/') == std::string::npos ? 0 : name.find_last_of('/') + 1);
  std::string clean;
  for (unsigned char c : base)
    if (c >= 0x20 && c != 0x7f && c != '\\') clean += (char)c;
  while (!clean.empty() && (clean[0] == '.' || clean[0] == '-' || clean[0] == ' ')) clean.erase(0, 1);
  if (clean.size() > 200) clean = clean.substr(clean.size() - 200);
  if (clean.empty()) clean = "download";
  size_t dot = clean.rfind('.');
  std::string stem = dot == std::string::npos || dot == 0 ? clean : clean.substr(0, dot);
  std::string ext = dot == std::string::npos || dot == 0 ? "" : clean.substr(dot);
  for (int i = 0; i < 1000; i++) {
    std::string path = dir + "/" + (i ? stem + " (" + std::to_string(i) + ")" + ext : clean);
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
      if (errno == EEXIST) continue;
      throw std::runtime_error("cannot write " + path + ": " + strerror(errno));
    }
    size_t off = 0;
    while (off < data.size()) {
      ssize_t n = write(fd, data.data() + off, data.size() - off);
      if (n < 0) {
        if (errno == EINTR) continue;
        std::string err = strerror(errno);
        close(fd);
        unlink(path.c_str());
        throw std::runtime_error("cannot write " + path + ": " + err);
      }
      off += (size_t)n;
    }
    close(fd);
    return path;
  }
  throw std::runtime_error("cannot find a free file name for " + clean + " in " + dir);
}

bool looks_like_text(const std::string &data) {
  size_t n = std::min<size_t>(data.size(), 65536), ctrl = 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = data[i];
    if (c == 0) return false;
    if (c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\f' && c != 0x1b) ctrl++;
  }
  return ctrl * 100 <= n;
}

static FILE *g_log = nullptr;
static std::mutex g_log_mtx;

void log_open(const std::string &path) {
  std::lock_guard<std::mutex> l(g_log_mtx);
  if (g_log) fclose(g_log);
  g_log = fopen(path.c_str(), "a");
  if (g_log) chmod(path.c_str(), 0600);
}

void log(const char *fmt, ...) {
  std::lock_guard<std::mutex> l(g_log_mtx);
  if (!g_log) return;
  fprintf(g_log, "%s ", fmt_time(now_ms(), "%Y-%m-%d %H:%M:%S").c_str());
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_log, fmt, ap);
  va_end(ap);
  fputc('\n', g_log);
  fflush(g_log);
}

std::string server_of(const std::string &mxid) {
  auto p = mxid.find(':');
  return p == std::string::npos ? "" : mxid.substr(p + 1);
}

std::string localpart(const std::string &mxid) {
  auto p = mxid.find(':');
  std::string l = p == std::string::npos ? mxid : mxid.substr(0, p);
  if (!l.empty() && (l[0] == '@' || l[0] == '#' || l[0] == '!')) l = l.substr(1);
  return l;
}

}  // namespace util
