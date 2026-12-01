#include "client.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>

#include "crypto.h"
#include "http.h"

using util::url_encode;

static thread_local Http t_http;

// ---------------------------------------------------------------------------
// Room helpers
// ---------------------------------------------------------------------------

std::string Room::member_name(const std::string &user) const {
  auto it = members.find(user);
  if (it != members.end() && !it->second.name.empty()) return it->second.name;
  return user;
}

int Room::power_of(const std::string &user) const {
  if (power_levels.contains("users") && power_levels["users"].contains(user) &&
      power_levels["users"][user].is_number())
    return power_levels["users"][user].get<int>();
  return power_levels.value("users_default", 0);
}

std::string Room::display_name(const std::string &me) const {
  if (!name.empty()) return name;
  if (!canonical_alias.empty()) return canonical_alias;
  std::vector<std::string> names;
  for (auto &h : heroes)
    if (h != me) names.push_back(member_name(h));
  if (names.empty())
    for (auto &[uid, m] : members)
      if (uid != me && (m.membership == "join" || m.membership == "invite")) {
        names.push_back(member_name(uid));
        if (names.size() >= 3) break;
      }
  if (names.empty()) return membership == "invite" && !inviter.empty() ? inviter : "Empty room";
  std::string out;
  for (size_t i = 0; i < names.size(); i++) out += (i ? ", " : "") + names[i];
  int total = joined_count + invited_count - 1;
  if (total > (int)names.size() + 1) out += " and " + std::to_string(total - names.size()) + " others";
  return out;
}

// ---------------------------------------------------------------------------

Client::Client() = default;

Client::~Client() { stop(); }

bool Client::open_store(const std::string &dir, std::string &err) {
  data_dir = dir;
  return store.open(dir + "/store.db", err);
}

bool Client::load_session() {
  auto hs = store.get("homeserver"), uid = store.get("user_id"), dev = store.get("device_id"),
       tok = store.get("access_token");
  if (!hs || !uid || !dev || !tok) return false;
  homeserver = *hs;
  user_id = *uid;
  device_id = *dev;
  access_token = *tok;
  return true;
}

std::string Client::discover_homeserver(const std::string &server_name) {
  std::string base = "https://" + server_name;
  HttpResponse r = t_http.request("GET", base + "/.well-known/matrix/client", "", {}, 15);
  if (r.status == 200) {
    try {
      json j = json::parse(r.body);
      std::string url = jobj(j, "m.homeserver").value("base_url", "");
      while (!url.empty() && url.back() == '/') url.pop_back();
      if (!url.empty()) return url;
    } catch (...) {
    }
  }
  return base;
}

json Client::login_flows(const std::string &hs) {
  homeserver = hs;
  return api("GET", "/login");
}

void Client::login(const std::string &hs, const json &body) {
  homeserver = hs;
  json r = api("POST", "/login", body);
  user_id = r.value("user_id", "");
  device_id = r.value("device_id", "");
  access_token = r.value("access_token", "");
  if (r.contains("well_known") && r["well_known"].contains("m.homeserver")) {
    std::string url = r["well_known"]["m.homeserver"].value("base_url", "");
    while (!url.empty() && url.back() == '/') url.pop_back();
    if (!url.empty()) homeserver = url;
  }
  if (user_id.empty() || device_id.empty() || access_token.empty())
    throw std::runtime_error("login response incomplete");
  store.set("homeserver", homeserver);
  store.set("user_id", user_id);
  store.set("device_id", device_id);
  store.set("access_token", access_token);
}

void Client::logout() {
  try {
    api("POST", "/logout", json::object());
  } catch (...) {
  }
  for (const char *k : {"access_token", "device_id", "user_id", "olm_account", "sync_token",
                        "keys_uploaded"})
    store.del(k);
}

// ---------------------------------------------------------------------------
// REST
// ---------------------------------------------------------------------------

json Client::api(const std::string &method, const std::string &path, const json &body,
                 long timeout, bool retry_rate_limit) {
  std::string url = homeserver + (util::starts_with(path, "/_matrix") ? "" : "/_matrix/client/v3") + path;
  std::vector<std::string> headers = {"Content-Type: application/json",
                                      "Accept: application/json"};
  if (!access_token.empty()) headers.push_back("Authorization: Bearer " + access_token);
  std::string data = body.is_null() ? (method == "GET" ? "" : "{}") : body.dump();
  for (int attempt = 0;; attempt++) {
    HttpResponse r = t_http.request(method, url, data, headers, timeout);
    if (r.status == 0) throw MatrixError(0, "M_NETWORK", r.error);
    json j;
    try {
      j = r.body.empty() ? json::object() : json::parse(r.body);
    } catch (...) {
      if (r.status >= 200 && r.status < 300) return json::object();
      throw MatrixError(r.status, "M_UNKNOWN", "HTTP " + std::to_string(r.status));
    }
    if (r.status >= 200 && r.status < 300) return j;
    std::string code = j.is_object() ? j.value("errcode", "M_UNKNOWN") : "M_UNKNOWN";
    std::string msg = j.is_object() ? j.value("error", code) : code;
    if (r.status == 429 && retry_rate_limit && attempt < 4) {
      int64_t wait = j.value("retry_after_ms", (int64_t)2000);
      std::this_thread::sleep_for(std::chrono::milliseconds(std::min<int64_t>(wait, 30000)));
      continue;
    }
    throw MatrixError(r.status, code, msg, j);
  }
}

json Client::api_uia(const std::string &method, const std::string &path, json body,
                     const std::string &password) {
  try {
    return api(method, path, body);
  } catch (const MatrixError &e) {
    if (e.status != 401 || !e.body.contains("flows")) throw;
    std::string session = e.body.value("session", "");
    bool has_password = false, has_reset = false;
    for (auto &f : e.body["flows"]) {
      auto st = jarr(f, "stages");
      if (st.size() == 1 && st[0] == "m.login.password") has_password = true;
      if (st.size() == 1 && st[0] == "org.matrix.cross_signing_reset") has_reset = true;
    }
    if (has_password && !password.empty()) {
      body["auth"] = {{"type", "m.login.password"},
                      {"identifier", {{"type", "m.id.user"}, {"user", user_id}}},
                      {"user", user_id},
                      {"password", password},
                      {"session", session}};
      return api(method, path, body);
    }
    if (has_reset) {
      std::string url;
      if (e.body.contains("params") && e.body["params"].contains("org.matrix.cross_signing_reset"))
        url = e.body["params"]["org.matrix.cross_signing_reset"].value("url", "");
      throw std::runtime_error("Your server requires approval in a browser: open " + url +
                               " , approve the reset, then run the command again.");
    }
    if (has_password) throw std::runtime_error("this action requires your account password");
    throw std::runtime_error("unsupported authentication flow: " + e.body["flows"].dump());
  }
}

std::string Client::media_url(const std::string &mxc) const {
  if (!util::starts_with(mxc, "mxc://")) return mxc;
  return homeserver + "/_matrix/client/v1/media/download/" + mxc.substr(6);
}

// ---------------------------------------------------------------------------
// threads
// ---------------------------------------------------------------------------

void Client::start() {
  running = true;
  Http::abort_all = false;
  sync_thread_ = std::thread([this] { sync_loop(); });
  worker_thread_ = std::thread([this] { worker_loop(queue_); });
  media_thread_ = std::thread([this] { worker_loop(media_queue_); });
}

void Client::stop() {
  if (!running && !sync_thread_.joinable()) return;
  running = false;
  Http::abort_all = true;
  for (Queue *q : {&queue_, &media_queue_}) {
    std::lock_guard<std::mutex> l(q->mtx);  // so a waiting worker can't miss the wakeup
    q->cv.notify_all();
  }
  for (std::thread *t : {&sync_thread_, &worker_thread_, &media_thread_})
    if (t->joinable()) t->join();
}

void Client::post(std::function<void()> job) {
  {
    std::lock_guard<std::mutex> l(queue_.mtx);
    queue_.jobs.push_back(std::move(job));
  }
  queue_.cv.notify_one();
}

void Client::post_media(std::function<void()> job) {
  {
    std::lock_guard<std::mutex> l(media_queue_.mtx);
    media_queue_.jobs.push_back(std::move(job));
  }
  media_queue_.cv.notify_one();
}

void Client::worker_loop(Queue &q) {
  while (running) {
    std::function<void()> job;
    {
      std::unique_lock<std::mutex> l(q.mtx);
      q.cv.wait(l, [&] { return !q.jobs.empty() || !running; });
      if (!running) return;
      job = std::move(q.jobs.front());
      q.jobs.pop_front();
    }
    try {
      job();
    } catch (const MatrixError &e) {
      error("", std::string("Error: ") + e.what() + " (" + e.errcode + ")");
    } catch (const std::exception &e) {
      error("", std::string("Error: ") + e.what());
    }
    dirty = true;
  }
}

void Client::info(const std::string &room_id, const std::string &text, TimelineEvent::Kind kind) {
  util::log("[%s] %s", room_id.empty() ? "status" : room_id.c_str(), text.c_str());
  TimelineEvent e;
  e.kind = kind;
  e.body = text;
  e.ts = util::now_ms();
  std::lock_guard<std::mutex> l(mtx);
  auto it = rooms.find(room_id);
  if (it == rooms.end()) {
    status_log.push_back(e);
    if (status_log.size() > 2000) status_log.pop_front();
  } else {
    it->second.timeline.push_back(e);
  }
  dirty = true;
}

void Client::ui_request(UiRequest r) {
  std::lock_guard<std::mutex> l(uimtx_);
  ui_queue_.push_back(std::move(r));
  dirty = true;
}

bool Client::pop_ui_request(UiRequest &out) {
  std::lock_guard<std::mutex> l(uimtx_);
  if (ui_queue_.empty()) return false;
  out = std::move(ui_queue_.front());
  ui_queue_.pop_front();
  return true;
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

void Client::sync_loop() {
  json filter = {
      {"room",
       {{"timeline", {{"limit", 40}}},
        {"state", {{"lazy_load_members", true}}},
        {"ephemeral", {{"types", {"m.typing"}}}}}},
      {"presence", {{"not_types", {"*"}}}}};
  std::string fstr = url_encode(filter.dump());
  std::string since;
  std::string previous_token = store.get("sync_token").value_or("");
  int backoff = 1;
  while (running) {
    std::string path = "/sync?filter=" + fstr + "&timeout=" + (since.empty() ? "0" : "30000");
    if (!since.empty()) path += "&since=" + url_encode(since);
    json r;
    try {
      {
        std::lock_guard<std::mutex> l(mtx);
        if (since.empty()) sync_state = "initial sync…";
      }
      dirty = true;
      r = api("GET", path, nullptr, since.empty() ? 600 : 90, false);
      backoff = 1;
    } catch (const MatrixError &e) {
      if (!running) break;
      if (e.errcode == "M_UNKNOWN_TOKEN") {
        error("", "The server rejected our access token (logged out elsewhere?). "
                  "Use /logout and start janus again to log in.");
        std::lock_guard<std::mutex> l(mtx);
        sync_state = "logged out";
        dirty = true;
        break;
      }
      {
        std::lock_guard<std::mutex> l(mtx);
        sync_state = std::string("offline: ") + e.what();
      }
      dirty = true;
      util::log("sync error: %s", e.what());
      for (int i = 0; i < backoff * 10 && running; i++)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      backoff = std::min(backoff * 2, 30);
      continue;
    }
    bool initial = since.empty();
    try {
      process_sync(r, initial);
    } catch (const std::exception &e) {
      util::log("process_sync: %s", e.what());
    }
    std::string next = r.value("next_batch", "");
    if (initial && crypto) {
      crypto->keys_changes_since(previous_token, next);
    }
    since = next;
    store.set("sync_token", since);
    if (crypto) crypto->after_sync(r);
    {
      std::lock_guard<std::mutex> l(mtx);
      sync_state = "connected";
    }
    if (initial) {
      initial_sync_done = true;
      if (crypto && !crypto->own_master_trusted()) {
        if (crypto->has_ssss())
          info("", "This session is not verified yet, so older encrypted messages can't be read. "
                   "Use /recovery (recovery key or passphrase) or /verify to verify with another "
                   "device.");
        else
          info("", "Encryption is not set up for this account yet. Use /bootstrap to create "
                   "a recovery key and key backup.");
      }
    }
    dirty = true;
  }
}

void Client::update_direct(const json &content) {
  direct.clear();
  for (auto &[u, rs] : content.items())
    if (rs.is_array())
      for (auto &r : rs)
        if (r.is_string()) direct[u].insert(r.get<std::string>());
  for (auto &[id, room] : rooms) room.is_direct = false;
  for (auto &[u, rs] : direct)
    for (auto &r : rs) {
      auto it = rooms.find(r);
      if (it != rooms.end()) it->second.is_direct = true;
    }
}

void Client::process_sync(const json &r, bool initial) {
  if (crypto && r.contains("to_device"))
    crypto->on_to_device(jarr(jobj(r, "to_device"), "events"));
  if (crypto && r.contains("device_lists")) crypto->on_device_lists(r["device_lists"]);

  if (r.contains("account_data")) {
    std::lock_guard<std::mutex> l(mtx);
    for (auto &ev : jarr(jobj(r, "account_data"), "events")) {
      std::string type = ev.value("type", "");
      account_data[type] = ev.value("content", json::object());
    }
  }
  if (!r.contains("rooms")) return;
  const json &rooms_j = r["rooms"];
  for (auto &[id, jr] : jobj(rooms_j, "join").items()) {
    try {
      process_room(id, jr, initial);
    } catch (const std::exception &e) {
      util::log("room %s: %s", id.c_str(), e.what());
    }
  }
  for (auto &[id, jr] : jobj(rooms_j, "invite").items()) process_invite(id, jr);
  for (auto &[id, jr] : jobj(rooms_j, "leave").items()) {
    std::string name;
    {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(id);
      if (it == rooms.end()) continue;
      name = it->second.display_name(user_id);
      rooms.erase(it);
    }
    if (!initial) info("", "You left " + name);
  }
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = account_data.find("m.direct");
    if (it != account_data.end()) update_direct(it->second);
  }
  dirty = true;
}

void Client::process_invite(const std::string &room_id, const json &jr) {
  std::string inviter, name;
  bool is_new;
  {
    std::lock_guard<std::mutex> l(mtx);
    is_new = !rooms.count(room_id);
    Room &room = rooms[room_id];
    room.id = room_id;
    room.membership = "invite";
    for (auto &ev : jarr(jobj(jr, "invite_state"), "events")) {
      apply_state(room, ev);
      if (ev.value("type", "") == "m.room.member" && ev.value("state_key", "") == user_id) {
        room.inviter = ev.value("sender", "");
        if (jobj(ev, "content").value("is_direct", false)) room.is_direct = true;
      }
    }
    room.last_activity = util::now_ms();
    inviter = room.inviter;
    name = room.display_name(user_id);
  }
  if (is_new) info("", inviter + " invited you to " + name + ". Open it and use /accept or /decline.");
}

json Client::decrypt_if_needed(const std::string &room_id, const json &ev) {
  if (!ev.is_object() || !ev.contains("type") || ev["type"] != "m.room.encrypted" || !crypto)
    return ev;
  if (!ev.contains("content") || !ev["content"].is_object() || ev["content"].empty())
    return ev;  // redacted
  DecryptResult r;
  try {
    r = crypto->decrypt_room(room_id, ev);
  } catch (const std::exception &e) {
    r.ok = false;
    r.error = std::string("malformed event: ") + e.what();
  }
  json out;
  if (r.ok) {
    out = r.event;
    out["mx_meta"] = {{"encrypted", true}, {"trust", r.trust}};
  } else {
    out = ev;
    out["mx_meta"] = {{"encrypted", true},
                      {"utd", r.error},
                      {"session", r.session_id},
                      {"sender_key", r.sender_key},
                      {"missing", r.missing_session}};
  }
  return out;
}

void Client::after_decrypt(const std::string &room_id, const json &ev, bool live) {
  try {
    // Verification messages inside rooms and key requests for undecryptable events.
    std::string type = ev.value("type", "");
    int64_t age = util::now_ms() - ev.value("origin_server_ts", (int64_t)0);
    if (crypto && age < 10 * 60 * 1000) {
      bool is_req = type == "m.room.message" && ev.contains("content") &&
                    jobj(ev, "content").value("msgtype", "") == "m.key.verification.request";
      if (is_req || util::starts_with(type, "m.key.verification.")) {
        crypto->verification_event(ev.value("sender", ""),
                                   is_req ? "m.key.verification.request" : type,
                                   ev.value("content", json::object()), room_id,
                                   ev.value("event_id", ""));
      }
    }
    if (crypto && ev.contains("mx_meta") && jobj(ev, "mx_meta").value("missing", false)) {
      std::string sid = jobj(ev, "mx_meta").value("session", ""),
                  sk = jobj(ev, "mx_meta").value("sender_key", "");
      post([this, room_id, sid, sk, live] { crypto->request_key(room_id, sid, sk, live); });
    }
  } catch (const std::exception &e) {
    util::log("bad event skipped: %s", e.what());
  }
}

void Client::process_room(const std::string &room_id, const json &jr, bool initial) {
  std::vector<json> timeline;
  for (auto &ev : jarr(jobj(jr, "timeline"), "events"))
    timeline.push_back(decrypt_if_needed(room_id, ev));

  std::vector<std::string> joined, left;
  bool encrypted;
  {
    std::lock_guard<std::mutex> l(mtx);
    bool is_new = !rooms.count(room_id);
    Room &room = rooms[room_id];
    room.id = room_id;
    room.membership = "join";
    bool limited = jobj(jr, "timeline").value("limited", false);
    if (limited && !initial && !is_new) {
      room.timeline.clear();
      room.event_ids.clear();
      room.history_end = false;
      room.prev_batch.clear();
      room.thread_of.clear();
      for (auto &[root, t] : room.threads) {
        t.events.clear();
        t.next_batch.clear();
        t.loaded = t.end = false;
      }
    }
    if (room.prev_batch.empty()) room.prev_batch = jobj(jr, "timeline").value("prev_batch", "");
    if (jr.contains("summary")) {
      auto &s = jr["summary"];
      if (s.contains("m.heroes")) room.heroes = s["m.heroes"].get<std::vector<std::string>>();
      room.joined_count = s.value("m.joined_member_count", room.joined_count);
      room.invited_count = s.value("m.invited_member_count", room.invited_count);
    }
    for (auto &ev : jarr(jobj(jr, "state"), "events")) apply_state(room, ev);
    for (auto &ev : timeline) {
      if (ev.is_object() && ev.contains("state_key")) {
        try {
          if (ev.value("type", "") == "m.room.member" && room.encrypted) {
            std::string m = jobj(ev, "content").value("membership", "");
            std::string sk = ev.value("state_key", "");
            if (m == "join" || m == "invite") joined.push_back(sk);
            else left.push_back(sk);
          }
        } catch (const std::exception &) {
        }
        apply_state(room, ev);
      }
      add_timeline(room, ev, false, !initial);
    }
    if (jr.contains("ephemeral")) {
      for (auto &ev : jarr(jobj(jr, "ephemeral"), "events"))
        if (ev.value("type", "") == "m.typing") {
          room.typing.clear();
          for (auto &u : jarr(jobj(ev, "content"), "user_ids"))
            if (u != user_id) room.typing.push_back(u);
        }
    }
    if (jr.contains("account_data")) {
      for (auto &ev : jarr(jobj(jr, "account_data"), "events"))
        if (ev.value("type", "") == "m.tag") {
          room.tags.clear();
          for (auto &[t, v] : jobj(ev["content"], "tags").items())
            room.tags.insert(t);
        }
    }
    if (jr.contains("unread_notifications")) {
      room.unread = jobj(jr, "unread_notifications").value("notification_count", room.unread);
      room.highlights = jobj(jr, "unread_notifications").value("highlight_count", room.highlights);
    }
    encrypted = room.encrypted;
  }
  if (crypto && encrypted) {
    if (!joined.empty()) crypto->track_users(joined);
    if (!left.empty()) crypto->rotate_room_session(room_id);
  }
  for (auto &ev : timeline) after_decrypt(room_id, ev, !initial);
}

void Client::apply_state(Room &room, const json &ev) {
  try {
    std::string type = ev.value("type", ""), sk = ev.value("state_key", "");
    const json c = ev.value("content", json::object());
    if (type == "m.room.name") room.name = c.value("name", "");
    else if (type == "m.room.topic") room.topic = c.value("topic", "");
    else if (type == "m.room.canonical_alias") room.canonical_alias = c.value("alias", "");
    else if (type == "m.room.encryption") {
      if (c.value("algorithm", "") == MEGOLM_ALGO) {
        room.encrypted = true;
        room.encryption = c;
      }
    } else if (type == "m.room.history_visibility")
      room.history_visibility = c.value("history_visibility", "shared");
    else if (type == "m.room.power_levels")
      room.power_levels = c;
    else if (type == "m.room.member") {
      std::string m = c.value("membership", "leave");
      if (m == "join" || m == "invite") {
        Member &mem = room.members[sk];
        mem.user_id = sk;
        mem.membership = m;
        mem.name = c.contains("displayname") && c["displayname"].is_string()
                       ? c["displayname"].get<std::string>()
                       : "";
        if (sk == user_id && !mem.name.empty()) my_name = mem.name;
      } else {
        room.members.erase(sk);
      }
    }
  } catch (const std::exception &e) {
    util::log("bad event skipped: %s", e.what());
  }
}

TimelineEvent *Client::find_event(Room &room, const std::string &event_id) {
  if (event_id.empty()) return nullptr;
  auto th = room.threads.find(event_id);
  if (room.event_ids.count(event_id)) {
    auto to = room.thread_of.find(event_id);
    auto &evs = to == room.thread_of.end() ? room.timeline : room.threads[to->second].events;
    for (auto it = evs.rbegin(); it != evs.rend(); ++it)
      if (it->event_id == event_id) return &*it;
  }
  if (th != room.threads.end() && th->second.have_root) return &th->second.root;
  return nullptr;
}

// http(s) URLs in plain text, without trailing punctuation.
static void find_links(const std::string &text, std::vector<std::string> &out) {
  size_t pos = 0;
  while (true) {
    size_t a = text.find("http", pos);
    if (a == std::string::npos) break;
    pos = a + 4;
    if (a > 0 && (isalnum((unsigned char)text[a - 1]) || text[a - 1] == '/')) continue;
    size_t p = a + 4;
    if (p < text.size() && text[p] == 's') p++;
    if (text.compare(p, 3, "://") != 0) continue;
    size_t e = p + 3;
    while (e < text.size() && !isspace((unsigned char)text[e]) && text[e] != '<' &&
           text[e] != '>' && text[e] != '"' && text[e] != '\'' && text[e] != '`')
      e++;
    std::string url = text.substr(a, e - a);
    while (!url.empty() && strchr(".,;:!?*_", url.back())) url.pop_back();
    // drop an unbalanced closing bracket, e.g. "(see https://x.org)"
    for (auto [open, close] : {std::pair<char, char>{'(', ')'}, {'[', ']'}})
      if (!url.empty() && url.back() == close &&
          std::count(url.begin(), url.end(), open) < std::count(url.begin(), url.end(), close))
        url.pop_back();
    if (url.size() > p + 3 - a && std::find(out.begin(), out.end(), url) == out.end())
      out.push_back(url);
    pos = e;
  }
}

// Links in a message: from the plain body and from <a href> in the HTML body.
static std::vector<std::string> message_links(const json &c) {
  std::vector<std::string> out;
  if (c.contains("body") && c["body"].is_string()) find_links(c["body"].get<std::string>(), out);
  if (c.contains("formatted_body") && c["formatted_body"].is_string()) {
    const std::string &h = c["formatted_body"].get_ref<const std::string &>();
    size_t pos = 0;
    while ((pos = h.find("href=\"", pos)) != std::string::npos) {
      pos += 6;
      size_t e = h.find('"', pos);
      if (e == std::string::npos) break;
      std::string url = h.substr(pos, e - pos);
      for (size_t k; (k = url.find("&amp;")) != std::string::npos;) url.replace(k, 5, "&");
      if ((util::starts_with(url, "https://") || util::starts_with(url, "http://")) &&
          std::find(out.begin(), out.end(), url) == out.end())
        out.push_back(url);
      pos = e;
    }
  }
  return out;
}

static bool is_media(const json &c) {
  std::string mt = c.value("msgtype", "");
  return mt == "m.image" || mt == "m.file" || mt == "m.video" || mt == "m.audio";
}

static std::string strip_reply_fallback(const std::string &body) {
  if (!util::starts_with(body, "> ")) return body;
  size_t pos = 0;
  while (pos < body.size() && util::starts_with(body.substr(pos), "> ")) {
    size_t nl = body.find('\n', pos);
    if (nl == std::string::npos) return body;
    pos = nl + 1;
  }
  if (pos < body.size() && body[pos] == '\n') pos++;
  return body.substr(pos);
}

static std::string render_message(const json &c, TimelineEvent::Kind &kind) {
  std::string mt = c.value("msgtype", ""), body = c.contains("body") && c["body"].is_string()
                                                      ? c["body"].get<std::string>()
                                                      : "";
  kind = TimelineEvent::MSG;
  if (mt == "m.emote") kind = TimelineEvent::EMOTE;
  else if (mt == "m.notice") kind = TimelineEvent::NOTICE;
  else if (mt == "m.image" || mt == "m.file" || mt == "m.video" || mt == "m.audio") {
    std::string what = mt.substr(2);
    std::string size;
    if (c.contains("info") && c["info"].contains("size") && c["info"]["size"].is_number()) {
      double s = c["info"]["size"].get<double>();
      char buf[32];
      if (s > 1048576) snprintf(buf, sizeof buf, " %.1f MB", s / 1048576);
      else snprintf(buf, sizeof buf, " %.0f kB", s / 1024);
      size = buf;
    }
    return "[" + what + "] " + body + size;
  } else if (mt == "m.location") {
    return "[location] " + body + " " + c.value("geo_uri", "");
  }
  return body;
}

bool Client::is_highlight(const std::string &body, const json &content) const {
  if (content.contains("m.mentions")) {
    for (auto &u : jarr(jobj(content, "m.mentions"), "user_ids"))
      if (u == user_id) return true;
    if (jobj(content, "m.mentions").value("room", false)) return true;
  }
  if (!my_name.empty() && util::icontains(body, my_name)) return true;
  std::string lp = util::localpart(user_id);
  return lp.size() > 2 && util::icontains(body, lp);
}

bool Client::make_entry(Room &room, const json &ev, TimelineEvent &out) {
  std::string type = ev.value("type", ""), sender = ev.value("sender", "");
  json c = ev.value("content", json::object());
  if (!c.is_object()) c = json::object();
  out.event_id = ev.value("event_id", "");
  out.sender = sender;
  out.type = type;
  out.ts = ev.value("origin_server_ts", util::now_ms());
  out.raw = json();
  const json rel = c.value("m.relates_to", json::object());
  std::string rel_type = rel.is_object() ? rel.value("rel_type", "") : "";
  if (rel_type == "m.thread") out.thread_root = rel.value("event_id", "");
  thread_aggregation(room, ev);
  if (ev.contains("mx_meta")) {
    const json &m = ev["mx_meta"];
    out.encrypted = m.value("encrypted", false);
    out.trust = m.value("trust", "");
    if (m.contains("utd")) {
      out.kind = TimelineEvent::UTD;
      out.body = "** Unable to decrypt: " + m.value("utd", "") + " **";
      out.session_id = m.value("session", "");
      json raw = ev;
      raw.erase("mx_meta");
      out.raw = raw;
      return true;
    }
  }
  bool redacted = ev.contains("unsigned") && ev["unsigned"].contains("redacted_because");

  if (type == "m.room.message" || type == "m.sticker" || (type == "m.room.encrypted" && redacted)) {
    if (redacted) {
      out.body = "(message deleted)";
      out.redacted = true;
      out.kind = TimelineEvent::NOTICE;
      return true;
    }
    if (c.value("msgtype", "") == "m.key.verification.request") return false;
    if (rel_type == "m.replace") {
      TimelineEvent *t = find_event(room, rel.value("event_id", ""));
      if (t && t->sender == sender && c.contains("m.new_content")) {
        TimelineEvent::Kind k;
        const json &nc = c["m.new_content"];
        t->body = render_message(nc, k);
        t->links = message_links(nc);
        t->media = is_media(nc) ? nc : json();
        t->edited = true;
      }
      return false;
    }
    if (type == "m.sticker") {
      out.body = "[sticker] " + c.value("body", "");
      return true;
    }
    out.body = render_message(c, out.kind);
    out.links = message_links(c);
    if (is_media(c)) out.media = c;
    // In threads, m.in_reply_to is only a fallback for clients without thread support.
    if (rel.is_object() && rel.contains("m.in_reply_to") && !rel.value("is_falling_back", false)) {
      out.reply_to = jobj(rel, "m.in_reply_to").value("event_id", "");
      out.body = strip_reply_fallback(out.body);
    }
    if (sender != user_id) out.highlight = is_highlight(out.body, c);
    return true;
  }
  if (type == "m.reaction") {
    if (rel_type != "m.annotation") return false;
    std::string target = rel.value("event_id", ""), key = rel.value("key", "");
    room.reaction_index[out.event_id] = {target, key, sender};
    if (TimelineEvent *t = find_event(room, target)) t->reactions[key].insert(sender);
    return false;
  }
  if (type == "m.room.redaction") {
    std::string target = ev.value("redacts", c.value("redacts", ""));
    auto ri = room.reaction_index.find(target);
    if (ri != room.reaction_index.end()) {
      if (TimelineEvent *t = find_event(room, ri->second[0])) {
        auto &set = t->reactions[ri->second[1]];
        set.erase(ri->second[2]);
        if (set.empty()) t->reactions.erase(ri->second[1]);
      }
      room.reaction_index.erase(ri);
    } else if (TimelineEvent *t = find_event(room, target)) {
      t->body = "(message deleted)";
      t->redacted = true;
      t->kind = TimelineEvent::NOTICE;
      t->reactions.clear();
    }
    return false;
  }

  // state events rendered as IRC-style status lines
  out.kind = TimelineEvent::STATE;
  std::string who = room.member_name(sender);
  if (type == "m.room.member") {
    std::string sk = ev.value("state_key", "");
    std::string m = c.value("membership", "");
    json prev = ev.contains("unsigned") ? jobj(ev, "unsigned").value("prev_content", json::object())
                                        : json::object();
    std::string pm = prev.value("membership", "");
    std::string target = c.contains("displayname") && c["displayname"].is_string()
                             ? c["displayname"].get<std::string>()
                             : room.member_name(sk);
    std::string reason = c.contains("reason") && c["reason"].is_string()
                             ? " (" + c["reason"].get<std::string>() + ")"
                             : "";
    if (m == "join") {
      if (pm == "join") {
        std::string pn = prev.contains("displayname") && prev["displayname"].is_string()
                             ? prev["displayname"].get<std::string>()
                             : sk;
        if (pn == target) return false;  // avatar change etc.
        out.body = pn + " is now known as " + target;
      } else {
        out.body = target + " (" + sk + ") joined";
      }
    } else if (m == "invite") {
      out.body = who + " invited " + target;
    } else if (m == "leave") {
      std::string tn = prev.contains("displayname") && prev["displayname"].is_string()
                           ? prev["displayname"].get<std::string>()
                           : sk;
      if (sender != sk) out.body = who + (pm == "ban" ? " unbanned " : " kicked ") + tn + reason;
      else if (pm == "invite") out.body = tn + " rejected the invite";
      else out.body = tn + " left" + reason;
    } else if (m == "ban") {
      out.body = who + " banned " + target + reason;
    } else if (m == "knock") {
      out.body = target + " asked to join";
    } else {
      return false;
    }
    return true;
  }
  if (type == "m.room.name") out.body = who + " changed the room name to \"" + c.value("name", "") + "\"";
  else if (type == "m.room.topic") out.body = who + " changed the topic to: " + c.value("topic", "");
  else if (type == "m.room.encryption") out.body = who + " enabled end-to-end encryption";
  else if (type == "m.room.create") out.body = who + " created the room";
  else if (type == "m.room.canonical_alias") out.body = who + " set the room address to " + c.value("alias", "(none)");
  else if (type == "m.room.history_visibility")
    out.body = who + " set history visibility to " + c.value("history_visibility", "");
  else if (type == "m.room.join_rules") out.body = who + " set join rule to " + c.value("join_rule", "");
  else if (type == "m.room.avatar") out.body = who + " changed the room avatar";
  else if (type == "m.room.tombstone")
    out.body = "This room was replaced: " + c.value("body", "") + " (" + c.value("replacement_room", "") + ")";
  else if (type == "m.room.encrypted" && !ev.contains("mx_meta"))
    out.body = "** encrypted event (crypto unavailable) **";
  else return false;
  return true;
}

// Reads the server's thread summary (bundled aggregation) of a thread root.
void Client::thread_aggregation(Room &room, const json &ev) {
  const json &agg = jobj(jobj(jobj(ev, "unsigned"), "m.relations"), "m.thread");
  if (agg.empty()) return;
  Thread &t = room.threads[ev.value("event_id", "")];
  t.count = std::max(t.count, agg.value("count", 0));
  const json &latest = jobj(agg, "latest_event");
  int64_t ts = latest.value("origin_server_ts", (int64_t)0);
  if (ts >= t.latest_ts) {
    t.latest_ts = ts;
    t.latest_sender = latest.value("sender", t.latest_sender);
  }
}

void Client::add_to_thread(Room &room, TimelineEvent &&e, bool live) {
  Thread &t = room.threads[e.thread_root];
  if (!e.event_id.empty()) room.thread_of[e.event_id] = e.thread_root;
  if (live || e.pending) t.count++;
  if (e.ts >= t.latest_ts) {
    t.latest_ts = e.ts;
    t.latest_sender = e.sender;
  }
  // Replies arrive from sync, room history and thread pagination: keep them sorted
  // (local echoes stay at the end).
  auto end = std::find_if(t.events.begin(), t.events.end(),
                          [](const TimelineEvent &x) { return x.pending; });
  auto pos = e.pending ? t.events.end()
                       : std::upper_bound(t.events.begin(), end, e.ts,
                                          [](int64_t ts, const TimelineEvent &x) { return ts < x.ts; });
  t.events.insert(pos, std::move(e));
  t.count = std::max(t.count, (int)t.events.size());
}

void Client::add_timeline(Room &room, const json &ev, bool prepend, bool live) {
  try {
    std::string eid = ev.value("event_id", "");
    if (!eid.empty() && room.event_ids.count(eid)) return;
    TimelineEvent e;
    if (!make_entry(room, ev, e)) {
      if (!eid.empty()) room.event_ids.insert(eid);
      return;
    }
    if (!eid.empty()) room.event_ids.insert(eid);
    std::string txn;
    if (ev.contains("unsigned")) txn = jobj(ev, "unsigned").value("transaction_id", "");
    if (!txn.empty() && e.sender == user_id) {
      for (auto &t : room.events_for(e.thread_root))
        if (t.txn_id == txn) {
          e.txn_id = txn;
          if (!e.thread_root.empty()) room.thread_of[eid] = e.thread_root;
          t = e;
          return;
        }
    }
    if (!e.thread_root.empty()) {
      if (live && e.highlight) bell = true;
      if (!prepend) room.last_activity = std::max(room.last_activity, e.ts);
      add_to_thread(room, std::move(e), live);
      return;
    }
    if (prepend) {
      room.timeline.push_front(e);
    } else {
      room.timeline.push_back(e);
      room.last_activity = std::max(room.last_activity, e.ts);
      if (live && e.highlight) bell = true;
    }
  } catch (const std::exception &e) {
    util::log("bad event skipped: %s", e.what());
  }
}

// ---------------------------------------------------------------------------
// late decryption
// ---------------------------------------------------------------------------

void Client::session_arrived(const std::string &room_id, const std::string &session_id) {
  std::lock_guard<std::mutex> l(redecrypt_mtx_);
  redecrypt_pending_.insert({room_id, session_id});
  if (redecrypt_scheduled_) return;
  redecrypt_scheduled_ = true;
  post([this] {
    std::set<std::pair<std::string, std::string>> todo;
    {
      std::lock_guard<std::mutex> l2(redecrypt_mtx_);
      todo.swap(redecrypt_pending_);
      redecrypt_scheduled_ = false;
    }
    std::map<std::string, std::set<std::string>> by_room;
    for (auto &[r, s] : todo) by_room[r].insert(s);
    for (auto &[room_id, sids] : by_room) {
      std::vector<json> raws;
      {
        std::lock_guard<std::mutex> l2(mtx);
        auto it = rooms.find(room_id);
        if (it == rooms.end()) continue;
        auto collect = [&](const TimelineEvent &t) {
          if (t.kind == TimelineEvent::UTD && sids.count(t.session_id) && !t.raw.is_null())
            raws.push_back(t.raw);
        };
        for (auto &t : it->second.timeline) collect(t);
        for (auto &[root, th] : it->second.threads) {
          for (auto &t : th.events) collect(t);
          if (th.have_root) collect(th.root);
        }
      }
      std::vector<json> dec;
      for (auto &raw : raws) dec.push_back(decrypt_if_needed(room_id, raw));
      {
        std::lock_guard<std::mutex> l2(mtx);
        auto it = rooms.find(room_id);
        if (it == rooms.end()) continue;
        Room &room = it->second;
        for (auto &ev : dec) {
          if (ev.contains("mx_meta") && ev["mx_meta"].contains("utd")) continue;
          std::string eid = ev.value("event_id", "");
          auto rt = room.threads.find(eid);
          if (rt != room.threads.end() && rt->second.have_root &&
              rt->second.root.kind == TimelineEvent::UTD) {
            TimelineEvent e;
            if (make_entry(room, ev, e)) rt->second.root = e;
          }
          auto to = room.thread_of.find(eid);
          auto &evs = to == room.thread_of.end() ? room.timeline : room.threads[to->second].events;
          for (auto t = evs.begin(); t != evs.end(); ++t) {
            if (t->event_id != eid) continue;
            TimelineEvent e;
            if (make_entry(room, ev, e)) {
              e.reactions = t->reactions;
              if (!e.thread_root.empty() && &evs == &room.timeline) {
                // the relation was only inside the encrypted content
                evs.erase(t);
                add_to_thread(room, std::move(e), false);
              } else {
                *t = e;
              }
            } else {
              evs.erase(t);
            }
            break;
          }
        }
      }
      for (auto &ev : dec) after_decrypt(room_id, ev, false);
    }
    dirty = true;
  });
}

// ---------------------------------------------------------------------------
// actions
// ---------------------------------------------------------------------------

std::vector<std::string> Client::key_recipients(const std::string &room_id) {
  std::lock_guard<std::mutex> l(mtx);
  std::vector<std::string> out;
  auto it = rooms.find(room_id);
  if (it == rooms.end()) return out;
  bool include_invited = it->second.history_visibility != "joined";
  for (auto &[u, m] : it->second.members)
    if (m.membership == "join" || (include_invited && m.membership == "invite")) out.push_back(u);
  if (std::find(out.begin(), out.end(), user_id) == out.end()) out.push_back(user_id);
  return out;
}

void Client::ensure_members(const std::string &room_id) {
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end() || it->second.members_loaded || it->second.membership != "join") return;
  }
  json r = api("GET", "/rooms/" + url_encode(room_id) + "/members?not_membership=leave", nullptr, 120);
  std::vector<std::string> users;
  bool enc = false;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end()) return;
    for (auto &ev : jarr(r, "chunk")) {
      apply_state(it->second, ev);
      users.push_back(ev.value("state_key", ""));
    }
    it->second.members_loaded = true;
    enc = it->second.encrypted;
  }
  if (enc && crypto) crypto->track_users(users);
  dirty = true;
}

std::string Client::send_event(const std::string &room_id, const std::string &type, json content,
                               const std::string &txn_id) {
  bool enc;
  json settings;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end()) throw std::runtime_error("unknown room");
    enc = it->second.encrypted;
    settings = it->second.encryption;
  }
  std::string etype = type;
  json body = content;
  if (enc) {
    if (!crypto) throw std::runtime_error("encryption not available");
    ensure_members(room_id);
    json rel;
    if (content.contains("m.relates_to")) {
      rel = content["m.relates_to"];
      // Relations stay in clear text so servers can aggregate them; keep replies inside too.
      if (!rel.contains("m.in_reply_to")) content.erase("m.relates_to");
    }
    body = crypto->encrypt_room(room_id, settings, key_recipients(room_id), type, content);
    if (!rel.is_null()) body["m.relates_to"] = rel;
    etype = "m.room.encrypted";
  }
  std::string txn = txn_id.empty() ? util::random_id(20) : txn_id;
  json r = api("PUT", "/rooms/" + url_encode(room_id) + "/send/" + url_encode(etype) + "/" + txn, body);
  return r.value("event_id", "");
}

void Client::send_message(const std::string &room_id, const std::string &text,
                          const std::string &msgtype, const std::string &reply_to,
                          const std::string &edit_of, const std::string &thread_root) {
  json content = {{"msgtype", msgtype}, {"body", text}};
  json mentions = json::array();
  std::string txn = util::random_id(20);
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end()) return;
    Room &room = it->second;
    for (auto &[uid, m] : room.members) {
      if (uid == user_id) continue;
      if (text.find(uid) != std::string::npos ||
          (!m.name.empty() && m.name.size() > 1 &&
           (util::starts_with(text, m.name + ":") || util::starts_with(text, m.name + ","))))
        mentions.push_back(uid);
    }
    if (!reply_to.empty()) {
      content["m.relates_to"]["m.in_reply_to"]["event_id"] = reply_to;
      if (TimelineEvent *t = find_event(room, reply_to))
        if (t->sender != user_id && !t->sender.empty()) mentions.push_back(t->sender);
    }
    if (!thread_root.empty() && edit_of.empty()) {
      // Clients without thread support show this as a reply to the latest message.
      std::string fallback = thread_root;
      auto th = room.threads.find(thread_root);
      if (th != room.threads.end())
        for (auto t = th->second.events.rbegin(); t != th->second.events.rend(); ++t)
          if (!t->event_id.empty()) {
            fallback = t->event_id;
            break;
          }
      content["m.relates_to"]["rel_type"] = "m.thread";
      content["m.relates_to"]["event_id"] = thread_root;
      content["m.relates_to"]["is_falling_back"] = reply_to.empty();
      if (reply_to.empty()) content["m.relates_to"]["m.in_reply_to"]["event_id"] = fallback;
    }
    if (edit_of.empty()) {
      TimelineEvent e;
      e.txn_id = txn;
      e.sender = user_id;
      e.type = "m.room.message";
      e.body = text;
      e.ts = util::now_ms();
      e.pending = true;
      e.encrypted = room.encrypted;
      e.reply_to = reply_to;
      e.thread_root = thread_root;
      e.kind = msgtype == "m.emote" ? TimelineEvent::EMOTE
               : msgtype == "m.notice" ? TimelineEvent::NOTICE
                                       : TimelineEvent::MSG;
      if (thread_root.empty()) room.timeline.push_back(e);
      else add_to_thread(room, std::move(e), false);
    }
  }
  content["m.mentions"] = {{"user_ids", mentions}};
  if (!edit_of.empty()) {
    json nc = content;
    nc.erase("m.relates_to");
    content = {{"msgtype", msgtype},
               {"body", "* " + text},
               {"m.new_content", nc},
               {"m.mentions", content["m.mentions"]},
               {"m.relates_to", {{"rel_type", "m.replace"}, {"event_id", edit_of}}}};
  }
  dirty = true;
  std::string echo_in = edit_of.empty() ? thread_root : "";
  post([this, room_id, content, txn, echo_in] {
    std::string eid;
    try {
      eid = send_event(room_id, "m.room.message", content, txn);
    } catch (const std::exception &e) {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it != rooms.end())
        for (auto &t : it->second.events_for(echo_in))
          if (t.txn_id == txn) {
            t.pending = false;
            t.failed = true;
          }
      dirty = true;
      throw;
    }
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it != rooms.end())
      for (auto &t : it->second.events_for(echo_in))
        if (t.txn_id == txn && t.pending) {
          t.pending = false;
          if (!it->second.event_ids.count(eid)) {
            t.event_id = eid;
            it->second.event_ids.insert(eid);
            if (!echo_in.empty()) it->second.thread_of[eid] = echo_in;
          }
        }
  });
}

void Client::send_reaction(const std::string &room_id, const std::string &event_id,
                           const std::string &key) {
  post([this, room_id, event_id, key] {
    send_event(room_id, "m.reaction",
               {{"m.relates_to", {{"rel_type", "m.annotation"}, {"event_id", event_id}, {"key", key}}}});
  });
}

void Client::redact(const std::string &room_id, const std::string &event_id,
                    const std::string &reason) {
  post([this, room_id, event_id, reason] {
    json body = json::object();
    if (!reason.empty()) body["reason"] = reason;
    api("PUT", "/rooms/" + url_encode(room_id) + "/redact/" + url_encode(event_id) + "/" +
                   util::random_id(16),
        body);
  });
}

void Client::load_history(const std::string &room_id) {
  std::string from;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end()) return;
    Room &r = it->second;
    if (r.history_loading || r.history_end || r.membership != "join") return;
    if (r.prev_batch.empty()) {
      r.history_end = true;
      return;
    }
    r.history_loading = true;
    from = r.prev_batch;
  }
  post([this, room_id, from] {
    json filter = {{"lazy_load_members", true}};
    json r;
    try {
      r = api("GET", "/rooms/" + url_encode(room_id) + "/messages?dir=b&limit=50&from=" +
                         url_encode(from) + "&filter=" + url_encode(filter.dump()));
    } catch (...) {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it != rooms.end()) it->second.history_loading = false;
      throw;
    }
    std::vector<json> evs;
    for (auto &ev : jarr(r, "chunk")) evs.push_back(decrypt_if_needed(room_id, ev));
    {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it == rooms.end()) return;
      Room &room = it->second;
      for (auto &ev : jarr(r, "state"))
        if (ev.value("type", "") == "m.room.member" &&
            !room.members.count(ev.value("state_key", "")))
          apply_state(room, ev);
      for (auto &ev : evs) add_timeline(room, ev, true, false);
      room.history_loading = false;
      std::string end = r.value("end", "");
      if (end.empty() || evs.empty()) room.history_end = true;
      room.prev_batch = end;
    }
    for (auto &ev : evs) after_decrypt(room_id, ev, false);
    dirty = true;
  });
}

void Client::load_thread(const std::string &room_id, const std::string &root) {
  std::string from;
  bool need_root;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end() || it->second.membership != "join") return;
    Room &r = it->second;
    Thread &t = r.threads[root];
    if (t.loading || t.end) return;
    t.loading = true;
    from = t.next_batch;
    need_root = !t.have_root && !r.event_ids.count(root);
  }
  post([this, room_id, root, from, need_root] {
    std::string rid = url_encode(room_id);
    json root_ev, r;
    try {
      if (need_root) {
        try {
          root_ev = decrypt_if_needed(room_id, api("GET", "/rooms/" + rid + "/event/" + url_encode(root)));
        } catch (const MatrixError &e) {
          util::log("thread root %s: %s", root.c_str(), e.what());
        }
      }
      r = api("GET", "/_matrix/client/v1/rooms/" + rid + "/relations/" + url_encode(root) +
                         "/m.thread?dir=b&limit=50" + (from.empty() ? "" : "&from=" + url_encode(from)));
    } catch (...) {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it != rooms.end()) it->second.threads[root].loading = false;
      throw;
    }
    std::vector<json> evs;
    for (auto &ev : jarr(r, "chunk")) evs.push_back(decrypt_if_needed(room_id, ev));
    {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it == rooms.end()) return;
      Room &room = it->second;
      if (root_ev.is_object() && !room.event_ids.count(root)) {
        TimelineEvent e;
        if (make_entry(room, root_ev, e)) {
          Thread &t = room.threads[root];
          t.root = e;
          t.have_root = true;
        }
      }
      for (auto &ev : evs) add_timeline(room, ev, true, false);
      Thread &t = room.threads[root];
      t.loading = false;
      t.loaded = true;
      t.next_batch = r.value("next_batch", "");
      if (t.next_batch.empty()) t.end = true;
    }
    if (root_ev.is_object()) after_decrypt(room_id, root_ev, false);
    for (auto &ev : evs) after_decrypt(room_id, ev, false);
    dirty = true;
  });
}

void Client::list_threads(const std::string &room_id) {
  post([this, room_id] {
    json r = api("GET", "/_matrix/client/v1/rooms/" + url_encode(room_id) + "/threads?limit=50");
    std::vector<json> evs;
    for (auto &ev : jarr(r, "chunk")) evs.push_back(decrypt_if_needed(room_id, ev));
    {
      std::lock_guard<std::mutex> l(mtx);
      auto it = rooms.find(room_id);
      if (it == rooms.end()) return;
      Room &room = it->second;
      for (auto &ev : evs) {
        std::string eid = ev.value("event_id", "");
        if (eid.empty()) continue;
        TimelineEvent e;
        bool shown = make_entry(room, ev, e);  // also reads the thread summary
        Thread &t = room.threads[eid];
        if (shown && !room.event_ids.count(eid)) {
          t.root = e;
          t.have_root = true;
        }
      }
    }
    for (auto &ev : evs) after_decrypt(room_id, ev, false);
    dirty = true;
  });
}

std::string Client::download(const json &content) {
  bool encrypted = content.contains("file") && content["file"].is_object();
  const json &file = jobj(content, "file");
  std::string mxc = encrypted ? file.value("url", "") : content.value("url", "");
  if (!util::starts_with(mxc, "mxc://")) throw std::runtime_error("attachment has no mxc:// URL");
  std::vector<std::string> headers = {"Authorization: Bearer " + access_token};
  HttpResponse r = t_http.request("GET", media_url(mxc), "", headers, 600);
  if (r.status == 404 || r.status == 400) {  // servers without authenticated media (Matrix < 1.11)
    r = t_http.request("GET", homeserver + "/_matrix/media/v3/download/" + mxc.substr(6), "", headers, 600);
  }
  if (r.status == 0) throw MatrixError(0, "M_NETWORK", r.error);
  if (r.status != 200) throw MatrixError(r.status, "M_UNKNOWN", "download failed: HTTP " + std::to_string(r.status));
  if (!encrypted) return std::move(r.body);
  // Encrypted attachment: AES-256-CTR with a JWK key, SHA-256 of the ciphertext.
  std::string key = util::b64_decode(jobj(file, "key").value("k", ""));
  std::string iv = util::b64_decode(file.value("iv", ""));
  std::string want = jobj(file, "hashes").value("sha256", "");
  if (key.size() != 32 || iv.size() != 16 || want.empty())
    throw std::runtime_error("encrypted attachment has an invalid key");
  if (!util::const_eq(util::b64_decode(want), util::sha256(r.body)))
    throw std::runtime_error("attachment hash mismatch (corrupted or tampered with)");
  return util::aes256_ctr(key, iv, r.body);
}

void Client::mark_read(const std::string &room_id) {
  std::string eid;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = rooms.find(room_id);
    if (it == rooms.end() || it->second.membership != "join") return;
    Room &r = it->second;
    // An unthreaded receipt on the newest event, which may be a thread reply.
    int64_t ts = 0;
    auto newest = [&](const std::deque<TimelineEvent> &evs) {
      for (auto t = evs.rbegin(); t != evs.rend(); ++t)
        if (!t->event_id.empty() && !t->pending) {
          if (t->ts >= ts) {
            ts = t->ts;
            eid = t->event_id;
          }
          break;
        }
    };
    newest(r.timeline);
    for (auto &[root, th] : r.threads) newest(th.events);
    if (eid.empty() || eid == r.last_receipt) return;
    r.last_receipt = eid;
    r.unread = 0;
    r.highlights = 0;
  }
  post([this, room_id, eid] {
    api("POST", "/rooms/" + url_encode(room_id) + "/read_markers",
        {{"m.fully_read", eid}, {"m.read", eid}});
  });
}

void Client::set_typing(const std::string &room_id, bool typing) {
  post([this, room_id, typing] {
    json body = {{"typing", typing}};
    if (typing) body["timeout"] = 6000;
    api("PUT", "/rooms/" + url_encode(room_id) + "/typing/" + url_encode(user_id), body);
  });
}

void Client::join(const std::string &id_or_alias) {
  post([this, id_or_alias] {
    json r = api("POST", "/join/" + url_encode(id_or_alias), json::object());
    info("", "Joined " + id_or_alias + " (" + r.value("room_id", "") + ")");
  });
}

void Client::leave(const std::string &room_id) {
  post([this, room_id] {
    api("POST", "/rooms/" + url_encode(room_id) + "/leave", json::object());
    std::lock_guard<std::mutex> l(mtx);
    rooms.erase(room_id);
    dirty = true;
  });
}

std::string Client::find_dm(const std::string &user) {
  std::lock_guard<std::mutex> l(mtx);
  auto it = direct.find(user);
  if (it == direct.end()) return "";
  for (auto &r : it->second) {
    auto ri = rooms.find(r);
    if (ri != rooms.end() && ri->second.membership == "join") return r;
  }
  return "";
}

std::string Client::open_dm(const std::string &user) {
  std::string existing = find_dm(user);
  if (!existing.empty()) return existing;
  json body = {{"is_direct", true},
               {"invite", {user}},
               {"preset", "trusted_private_chat"},
               {"initial_state",
                {{{"type", "m.room.encryption"},
                  {"state_key", ""},
                  {"content", {{"algorithm", MEGOLM_ALGO}}}}}}};
  json r = api("POST", "/createRoom", body);
  std::string rid = r.value("room_id", "");
  json dm;
  {
    std::lock_guard<std::mutex> l(mtx);
    auto it = account_data.find("m.direct");
    dm = it != account_data.end() ? it->second : json::object();
  }
  if (!dm.contains(user)) dm[user] = json::array();
  dm[user].push_back(rid);
  api("PUT", "/user/" + url_encode(user_id) + "/account_data/m.direct", dm);
  {
    std::lock_guard<std::mutex> l(mtx);
    account_data["m.direct"] = dm;
    update_direct(dm);
  }
  return rid;
}

std::string Client::resolve_user(const std::string &room_id, const std::string &name) {
  if (util::starts_with(name, "@")) return name;
  std::lock_guard<std::mutex> l(mtx);
  auto it = rooms.find(room_id);
  if (it != rooms.end()) {
    for (auto &[uid, m] : it->second.members)
      if (util::lower(m.name) == util::lower(name)) return uid;
    for (auto &[uid, m] : it->second.members)
      if (util::lower(util::localpart(uid)) == util::lower(name)) return uid;
  }
  return "";
}
