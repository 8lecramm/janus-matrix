// Persistent storage (sqlite3): session, olm account/sessions, megolm sessions,
// device keys. The database file is created with mode 0600.
#pragma once

#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

struct OlmSessionRow {
  std::string sender_key, session_id, pickle;
  int64_t last_used = 0;
};

struct InboundRow {
  std::string room_id, session_id, sender_key, ed25519, pickle;
  std::string chain = "[]";  // json array of forwarding curve25519 keys
  bool backed_up = false;
  bool imported = false;     // came from backup/export/forward, not directly
};

struct OutboundRow {
  std::string room_id, pickle, shared = "{}";  // shared: json {user: [devices]}
  int64_t created = 0;
  int msg_count = 0;
};

struct UserKeysRow {
  std::string user_id, data;  // json {devices, master, self_signing, user_signing}
  bool outdated = true;
};

class Store {
 public:
  ~Store();
  bool open(const std::string &path, std::string &err);
  void close();

  std::optional<std::string> get(const std::string &k);
  void set(const std::string &k, const std::string &v);
  void del(const std::string &k);

  std::vector<OlmSessionRow> olm_sessions(const std::string &sender_key);
  void save_olm_session(const OlmSessionRow &r);

  std::optional<InboundRow> inbound(const std::string &room, const std::string &sid);
  void save_inbound(const InboundRow &r);
  std::vector<InboundRow> inbound_not_backed_up(int limit);
  std::vector<InboundRow> all_inbound();
  void mark_backed_up(const std::string &room, const std::string &sid);
  void reset_backed_up();
  int inbound_count();

  std::optional<OutboundRow> outbound(const std::string &room);
  void save_outbound(const OutboundRow &r);
  void del_outbound(const std::string &room);

  std::vector<UserKeysRow> all_user_keys();
  void save_user_keys(const UserKeysRow &r);

  // Run fn inside a transaction (for bulk imports).
  template <typename F>
  void transaction(F fn) {
    exec("BEGIN");
    try {
      fn();
      exec("COMMIT");
    } catch (...) {
      exec("ROLLBACK");
      throw;
    }
  }

 private:
  void exec(const char *sql);
  sqlite3 *db_ = nullptr;
  std::recursive_mutex mtx_;
};
