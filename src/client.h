// Matrix client core: data model, sync loop, worker queue and REST helpers.
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "store.h"
#include "util.h"

class Crypto;

struct MatrixError : std::runtime_error {
  MatrixError(long st, std::string code, const std::string &msg, json b = nullptr)
      : std::runtime_error(msg), status(st), errcode(std::move(code)), body(std::move(b)) {}
  long status;
  std::string errcode;
  json body;
};

struct TimelineEvent {
  enum Kind { MSG, EMOTE, NOTICE, STATE, INFO, ERROR, UTD };
  std::string event_id, txn_id, sender, type;
  std::string body;            // text to display
  int64_t ts = 0;
  Kind kind = MSG;
  bool encrypted = false;
  bool pending = false;        // local echo not yet acknowledged
  bool failed = false;         // sending failed
  bool edited = false;
  bool redacted = false;
  bool highlight = false;
  std::string reply_to;        // event id this replies to
  std::string thread_root;     // root event id if this event is part of a thread
  std::vector<std::string> links;  // URLs found in the message
  json media;                  // content of m.image/m.file/... (url or file, info, body)
  std::string session_id;      // megolm session (for undecryptable events)
  std::string trust;           // "" ok, otherwise a warning about the sender device
  json raw;                    // original event (kept for UTD retries)
  std::map<std::string, std::set<std::string>> reactions;  // key -> senders
};

// Replies to one thread root (kept out of the room's main timeline).
struct Thread {
  std::deque<TimelineEvent> events;  // sorted by timestamp
  TimelineEvent root;                // only used if the root is not in the main timeline
  bool have_root = false;
  int count = 0;                     // number of replies (server aggregation + live)
  std::string latest_sender;
  int64_t latest_ts = 0;
  std::string next_batch;            // pagination token for older replies
  bool loading = false, loaded = false, end = false;
  int replies() const { return std::max(count, (int)events.size()); }
};

struct Member {
  std::string user_id, name, membership;
  int power = 0;
};

struct Room {
  // The main timeline, or the replies of the given thread root.
  std::deque<TimelineEvent> &events_for(const std::string &thread_root) {
    return thread_root.empty() ? timeline : threads[thread_root].events;
  }

  std::string id, name, topic, canonical_alias;
  std::string membership = "join";  // join | invite
  std::string inviter;
  bool encrypted = false;
  json encryption;                  // m.room.encryption content
  std::string history_visibility = "shared";
  std::map<std::string, Member> members;
  bool members_loaded = false;
  std::vector<std::string> heroes;
  int joined_count = 0, invited_count = 0;
  std::deque<TimelineEvent> timeline;
  std::set<std::string> event_ids;
  std::string prev_batch;
  bool history_loading = false, history_end = false;
  int unread = 0, highlights = 0;
  int64_t last_activity = 0;
  bool is_direct = false;
  std::set<std::string> tags;
  std::vector<std::string> typing;
  json power_levels = json::object();
  std::string last_receipt;
  // reaction event id -> (target event id, key, sender)
  std::map<std::string, std::array<std::string, 3>> reaction_index;
  std::map<std::string, Thread> threads;          // root event id -> thread
  std::map<std::string, std::string> thread_of;   // event id -> thread root

  std::string display_name(const std::string &me) const;
  int power_of(const std::string &user) const;
  std::string member_name(const std::string &user) const;
};

// Something the UI should show the user: a masked prompt or a choice dialog.
struct UiRequest {
  enum Type { PROMPT, DIALOG, CLOSE_DIALOG, PAGER } type = DIALOG;
  std::string id;                 // used to close/replace dialogs
  std::string title;
  std::vector<std::string> lines;
  bool masked = true;             // PROMPT: hide input
  std::vector<std::pair<int, std::string>> options;  // DIALOG: key -> label
  std::function<void(const std::string &)> on_submit;  // PROMPT result
  std::function<void(int)> on_choice;                  // DIALOG choice
  std::string data, filename;                          // PAGER: file content and name
};

class Client {
 public:
  Client();
  ~Client();

  // ---- session ------------------------------------------------------------
  bool open_store(const std::string &dir, std::string &err);
  bool load_session();
  std::string discover_homeserver(const std::string &server_name);
  json login_flows(const std::string &hs);
  void login(const std::string &hs, const json &body);  // throws
  void logout();
  void start();
  void stop();

  // ---- REST ---------------------------------------------------------------
  json api(const std::string &method, const std::string &path, const json &body = nullptr,
           long timeout = 30, bool retry_rate_limit = true);
  // Request with user-interactive auth: will ask for the password if needed.
  json api_uia(const std::string &method, const std::string &path, json body,
               const std::string &password);
  std::string media_url(const std::string &mxc) const;

  // ---- worker queue -------------------------------------------------------
  void post(std::function<void()> job);

  // ---- messages to the user -----------------------------------------------
  void info(const std::string &room_id, const std::string &text,
            TimelineEvent::Kind kind = TimelineEvent::INFO);
  void error(const std::string &room_id, const std::string &text) {
    info(room_id, text, TimelineEvent::ERROR);
  }
  void ui_request(UiRequest r);
  bool pop_ui_request(UiRequest &out);

  // ---- actions (called from UI thread, run on the worker) ------------------
  void command(const std::string &room_id, const std::string &line);  // commands.cpp
  void send_message(const std::string &room_id, const std::string &text,
                    const std::string &msgtype, const std::string &reply_to = "",
                    const std::string &edit_of = "", const std::string &thread_root = "");
  // Synchronous (call from worker/sync threads). Encrypts if the room is encrypted.
  std::string send_event(const std::string &room_id, const std::string &type, json content,
                         const std::string &txn_id = "");
  void send_reaction(const std::string &room_id, const std::string &event_id,
                     const std::string &key);
  void redact(const std::string &room_id, const std::string &event_id,
              const std::string &reason = "");
  void load_history(const std::string &room_id);
  // Fetches the root (if needed) and the next page of older replies of a thread.
  void load_thread(const std::string &room_id, const std::string &root);
  // Fetches the room's thread list from the server (/threads).
  void list_threads(const std::string &room_id);
  // Downloads (and decrypts) an attachment; `content` is TimelineEvent::media. Blocking.
  std::string download(const json &content);
  // Runs a job on the media thread, so large downloads don't block other requests.
  void post_media(std::function<void()> job);
  void ensure_members(const std::string &room_id);
  void mark_read(const std::string &room_id);
  void set_typing(const std::string &room_id, bool typing);
  void join(const std::string &id_or_alias);
  void leave(const std::string &room_id);
  std::string open_dm(const std::string &user_id);  // returns room id ("" if pending)
  std::string find_dm(const std::string &user_id);
  std::string resolve_user(const std::string &room_id, const std::string &name);

  // Re-try decryption of events from a megolm session that just became available.
  void session_arrived(const std::string &room_id, const std::string &session_id);

  // Members of an encrypted room that should receive room keys.
  std::vector<std::string> key_recipients(const std::string &room_id);

  // ---- state (guarded by mtx) ---------------------------------------------
  std::mutex mtx;
  std::map<std::string, Room> rooms;
  std::deque<TimelineEvent> status_log;
  std::map<std::string, json> account_data;
  std::map<std::string, std::set<std::string>> direct;  // user -> room ids
  std::string sync_state = "connecting";
  std::string my_name;
  std::atomic<bool> dirty{true};
  std::atomic<bool> running{false};
  std::atomic<bool> initial_sync_done{false};
  std::atomic<bool> bell{false};
  std::atomic<bool> wipe_on_exit{false};  // set by /logout

  std::string homeserver, user_id, device_id, access_token;
  Store store;
  std::unique_ptr<Crypto> crypto;
  std::string data_dir;

 private:
  void sync_loop();
  struct Queue {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<std::function<void()>> jobs;
  };
  void worker_loop(Queue &q);
  void add_to_thread(Room &room, TimelineEvent &&e, bool live);
  void thread_aggregation(Room &room, const json &ev);
  void process_sync(const json &r, bool initial);
  void process_room(const std::string &room_id, const json &jr, bool initial);
  void process_invite(const std::string &room_id, const json &jr);
  void apply_state(Room &room, const json &ev);
  // Turns a raw event into a timeline entry (handles edits/reactions/redactions).
  // Returns false if the event should not be shown on its own.
  bool make_entry(Room &room, const json &ev, TimelineEvent &out);
  void add_timeline(Room &room, const json &ev, bool prepend, bool live);
  // Decrypts m.room.encrypted events; adds an "mx_meta" object describing the result.
  json decrypt_if_needed(const std::string &room_id, const json &ev);
  void after_decrypt(const std::string &room_id, const json &ev, bool live);
  TimelineEvent *find_event(Room &room, const std::string &event_id);
  void handle_verification_room_event(const std::string &room_id, const json &ev);
  bool is_highlight(const std::string &body, const json &content) const;
  void update_direct(const json &content);

  std::thread sync_thread_, worker_thread_, media_thread_;
  Queue queue_, media_queue_;
  std::mutex uimtx_;
  std::deque<UiRequest> ui_queue_;
  std::mutex redecrypt_mtx_;
  std::set<std::pair<std::string, std::string>> redecrypt_pending_;
  bool redecrypt_scheduled_ = false;
};
