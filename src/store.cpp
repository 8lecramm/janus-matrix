#include "store.h"

#include <sqlite3.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <stdexcept>

#include "util.h"

namespace {

// Tiny RAII prepared statement helper.
class Stmt {
 public:
  Stmt(sqlite3 *db, const char *sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr) != SQLITE_OK)
      throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(db));
  }
  ~Stmt() { sqlite3_finalize(s_); }
  Stmt &bind(int i, const std::string &v) {
    sqlite3_bind_text(s_, i, v.data(), (int)v.size(), SQLITE_TRANSIENT);
    return *this;
  }
  Stmt &bind(int i, int64_t v) {
    sqlite3_bind_int64(s_, i, v);
    return *this;
  }
  bool step() {
    int rc = sqlite3_step(s_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw std::runtime_error(std::string("sqlite step: ") +
                             sqlite3_errmsg(sqlite3_db_handle(s_)));
  }
  std::string text(int i) {
    const unsigned char *t = sqlite3_column_text(s_, i);
    return t ? std::string(reinterpret_cast<const char *>(t), sqlite3_column_bytes(s_, i))
             : std::string();
  }
  int64_t num(int i) { return sqlite3_column_int64(s_, i); }

 private:
  sqlite3_stmt *s_ = nullptr;
};

}  // namespace

Store::~Store() { close(); }

void Store::close() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (db_) sqlite3_close(db_);
  db_ = nullptr;
}

void Store::exec(const char *sql) {
  char *err = nullptr;
  if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    std::string e = err ? err : "?";
    sqlite3_free(err);
    throw std::runtime_error("sqlite: " + e);
  }
}

bool Store::open(const std::string &path, std::string &err) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  // Create the file with restrictive permissions before sqlite touches it.
  int fd = ::open(path.c_str(), O_CREAT | O_RDWR, 0600);
  if (fd >= 0) ::close(fd);
  chmod(path.c_str(), 0600);
  if (sqlite3_open_v2(path.c_str(), &db_,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      nullptr) != SQLITE_OK) {
    err = db_ ? sqlite3_errmsg(db_) : "cannot open database";
    return false;
  }
  try {
    exec("PRAGMA journal_mode=WAL");
    exec("PRAGMA synchronous=NORMAL");
    exec(
        "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS olm_sessions (sender_key TEXT, session_id TEXT, "
        "  pickle TEXT, last_used INTEGER, PRIMARY KEY(sender_key, session_id));"
        "CREATE TABLE IF NOT EXISTS inbound (room_id TEXT, session_id TEXT, sender_key TEXT, "
        "  ed25519 TEXT, pickle TEXT, chain TEXT, backed_up INTEGER, imported INTEGER, "
        "  PRIMARY KEY(room_id, session_id));"
        "CREATE TABLE IF NOT EXISTS outbound (room_id TEXT PRIMARY KEY, pickle TEXT, "
        "  shared TEXT, created INTEGER, msg_count INTEGER);"
        "CREATE TABLE IF NOT EXISTS user_keys (user_id TEXT PRIMARY KEY, data TEXT, "
        "  outdated INTEGER);");
  } catch (const std::exception &e) {
    err = e.what();
    return false;
  }
  return true;
}

std::optional<std::string> Store::get(const std::string &k) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT v FROM kv WHERE k=?");
  s.bind(1, k);
  if (s.step()) return s.text(0);
  return std::nullopt;
}

void Store::set(const std::string &k, const std::string &v) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)");
  s.bind(1, k).bind(2, v).step();
}

void Store::del(const std::string &k) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "DELETE FROM kv WHERE k=?");
  s.bind(1, k).step();
}

std::vector<OlmSessionRow> Store::olm_sessions(const std::string &sender_key) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_,
         "SELECT sender_key, session_id, pickle, last_used FROM olm_sessions "
         "WHERE sender_key=? ORDER BY last_used DESC");
  s.bind(1, sender_key);
  std::vector<OlmSessionRow> out;
  while (s.step()) out.push_back({s.text(0), s.text(1), s.text(2), s.num(3)});
  return out;
}

void Store::save_olm_session(const OlmSessionRow &r) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "INSERT OR REPLACE INTO olm_sessions VALUES (?, ?, ?, ?)");
  s.bind(1, r.sender_key).bind(2, r.session_id).bind(3, r.pickle).bind(4, r.last_used).step();
}

static InboundRow read_inbound(Stmt &s) {
  InboundRow r;
  r.room_id = s.text(0);
  r.session_id = s.text(1);
  r.sender_key = s.text(2);
  r.ed25519 = s.text(3);
  r.pickle = s.text(4);
  r.chain = s.text(5);
  r.backed_up = s.num(6) != 0;
  r.imported = s.num(7) != 0;
  return r;
}

#define INBOUND_COLS "room_id, session_id, sender_key, ed25519, pickle, chain, backed_up, imported"

std::optional<InboundRow> Store::inbound(const std::string &room, const std::string &sid) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT " INBOUND_COLS " FROM inbound WHERE room_id=? AND session_id=?");
  s.bind(1, room).bind(2, sid);
  if (s.step()) return read_inbound(s);
  return std::nullopt;
}

void Store::save_inbound(const InboundRow &r) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "INSERT OR REPLACE INTO inbound (" INBOUND_COLS ") VALUES (?,?,?,?,?,?,?,?)");
  s.bind(1, r.room_id).bind(2, r.session_id).bind(3, r.sender_key).bind(4, r.ed25519)
      .bind(5, r.pickle).bind(6, r.chain).bind(7, (int64_t)r.backed_up)
      .bind(8, (int64_t)r.imported).step();
}

std::vector<InboundRow> Store::inbound_not_backed_up(int limit) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT " INBOUND_COLS " FROM inbound WHERE backed_up=0 LIMIT ?");
  s.bind(1, (int64_t)limit);
  std::vector<InboundRow> out;
  while (s.step()) out.push_back(read_inbound(s));
  return out;
}

std::vector<InboundRow> Store::all_inbound() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT " INBOUND_COLS " FROM inbound");
  std::vector<InboundRow> out;
  while (s.step()) out.push_back(read_inbound(s));
  return out;
}

void Store::mark_backed_up(const std::string &room, const std::string &sid) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "UPDATE inbound SET backed_up=1 WHERE room_id=? AND session_id=?");
  s.bind(1, room).bind(2, sid).step();
}

void Store::reset_backed_up() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  exec("UPDATE inbound SET backed_up=0");
}

int Store::inbound_count() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT COUNT(*) FROM inbound");
  return s.step() ? (int)s.num(0) : 0;
}

std::optional<OutboundRow> Store::outbound(const std::string &room) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT room_id, pickle, shared, created, msg_count FROM outbound WHERE room_id=?");
  s.bind(1, room);
  if (!s.step()) return std::nullopt;
  OutboundRow r;
  r.room_id = s.text(0);
  r.pickle = s.text(1);
  r.shared = s.text(2);
  r.created = s.num(3);
  r.msg_count = (int)s.num(4);
  return r;
}

void Store::save_outbound(const OutboundRow &r) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "INSERT OR REPLACE INTO outbound VALUES (?,?,?,?,?)");
  s.bind(1, r.room_id).bind(2, r.pickle).bind(3, r.shared).bind(4, r.created)
      .bind(5, (int64_t)r.msg_count).step();
}

void Store::del_outbound(const std::string &room) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "DELETE FROM outbound WHERE room_id=?");
  s.bind(1, room).step();
}

std::vector<UserKeysRow> Store::all_user_keys() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "SELECT user_id, data, outdated FROM user_keys");
  std::vector<UserKeysRow> out;
  while (s.step()) out.push_back({s.text(0), s.text(1), s.num(2) != 0});
  return out;
}

void Store::save_user_keys(const UserKeysRow &r) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Stmt s(db_, "INSERT OR REPLACE INTO user_keys VALUES (?,?,?)");
  s.bind(1, r.user_id).bind(2, r.data).bind(3, (int64_t)r.outdated).step();
}
