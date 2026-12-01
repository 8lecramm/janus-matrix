// IRC-style slash commands.
#include "client.h"
#include "crypto.h"

using util::url_encode;

namespace {

struct CmdHelp {
  const char *name, *args, *help;
};

const CmdHelp COMMANDS[] = {
    {"join", "<#alias|!id>", "join a room"},
    {"part", "[reason]", "leave the current room (alias: /leave)"},
    {"msg", "<@user> [text]", "open (or create) an encrypted DM, optionally send text (alias: /query)"},
    {"me", "<action>", "send an emote"},
    {"notice", "<text>", "send a notice"},
    {"topic", "[text]", "show or set the room topic"},
    {"nick", "<name>", "change your display name"},
    {"invite", "<@user>", "invite a user to the current room"},
    {"kick", "<user> [reason]", "remove a user from the room"},
    {"ban", "<user> [reason]", "ban a user"},
    {"unban", "<@user>", "unban a user"},
    {"op", "<user> [level]", "set a user's power level (default 50)"},
    {"names", "", "list room members"},
    {"whois", "<user>", "show a user's profile, devices and verification"},
    {"accept", "", "accept the invite for the current room"},
    {"decline", "", "decline the invite for the current room"},
    {"create", "<name> [--public] [--plain]", "create a room (encrypted unless --plain)"},
    {"encrypt", "", "enable end-to-end encryption in the current room"},
    {"reply", "<text>", "reply to the selected/last message"},
    {"edit", "<text>", "edit your selected/last message"},
    {"react", "<emoji|text>", "react to the selected/last message"},
    {"redact", "[reason]", "delete the selected/your last message (alias: /delete)"},
    {"history", "", "load older messages"},
    {"thread", "[close]", "open the thread of the selected/last message, or close it"},
    {"threads", "", "list the threads in this room"},
    {"open", "[n | url]", "open link n / the attachment of the selected or last message"},
    {"devices", "[@user]", "list devices and their verification state"},
    {"verify", "[@user [device]] | accept | cancel", "interactive emoji verification"},
    {"recovery", "[key or passphrase]", "unlock secret storage: verify this session and restore keys"},
    {"bootstrap", "[reset]", "set up cross-signing, secret storage and key backup (new recovery key)"},
    {"backup", "[status|restore]", "server side key backup"},
    {"keys", "export|import <file>", "export/import room keys (Element compatible file)"},
    {"secrets", "request", "ask your other verified devices for missing secrets"},
    {"rekey", "", "request missing keys for undecryptable messages in this room"},
    {"crypto", "", "show encryption status"},
    {"sort", "activity|name", "room list order"},
    {"goto", "<number|name>", "switch to a room"},
    {"clear", "", "clear the current buffer"},
    {"logout", "", "log out and delete this session"},
    {"quit", "", "exit janus (alias: /exit)"},
    {"help", "", "this list (F1 shows the keyboard shortcuts)"},
};

}  // namespace

void Client::command(const std::string &room_id, const std::string &line) {
  auto parts = util::split_ws(line, 2);
  if (parts.empty()) return;
  std::string cmd = util::lower(parts[0].substr(1));
  std::string arg = parts.size() > 1 ? parts[1] : "";
  auto args = util::split_ws(arg);
  auto need_room = [&]() {
    if (room_id.empty()) {
      error("", "/" + cmd + ": switch to a room first");
      return false;
    }
    return true;
  };
  auto need_arg = [&]() {
    if (arg.empty()) {
      error(room_id, "/" + cmd + ": missing argument (see /help)");
      return false;
    }
    return true;
  };
  std::string rid = url_encode(room_id);

  if (cmd == "help") {
    info(room_id, "Commands:");
    for (auto &c : COMMANDS)
      info(room_id, std::string("  /") + c.name + (*c.args ? " " : "") + c.args + "  —  " + c.help);
    info(room_id, "Keys: Tab/Shift-Tab switch pane, Ctrl-N/P next/prev room, Ctrl-A next active room, "
                  "Ctrl-K room switcher, PgUp/PgDn scroll, F1 help.");
    return;
  }
  if (cmd == "join" || cmd == "j") {
    if (need_arg()) join(args[0]);
    return;
  }
  if (cmd == "part" || cmd == "leave") {
    if (need_room()) leave(room_id);
    return;
  }
  if (cmd == "msg" || cmd == "query") {
    if (!need_arg()) return;
    auto p = util::split_ws(arg, 2);
    std::string user = resolve_user(room_id, p[0]);
    if (user.empty()) {
      error(room_id, "Unknown user " + p[0] + " (use the full @user:server id)");
      return;
    }
    std::string text = p.size() > 1 ? p[1] : "";
    post([this, user, text] {
      std::string r = open_dm(user);
      info("", "Direct chat with " + user + ": " + r);
      if (!text.empty()) {
        // wait until the room shows up in sync, then send
        for (int i = 0; i < 100; i++) {
          {
            std::lock_guard<std::mutex> l(mtx);
            if (rooms.count(r)) break;
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        send_message(r, text, "m.text");
      }
    });
    return;
  }
  if (cmd == "me") {
    if (need_room() && need_arg()) send_message(room_id, arg, "m.emote");
    return;
  }
  if (cmd == "notice") {
    if (need_room() && need_arg()) send_message(room_id, arg, "m.notice");
    return;
  }
  if (cmd == "topic") {
    if (!need_room()) return;
    if (arg.empty()) {
      std::string t;
      {
        std::lock_guard<std::mutex> l(mtx);
        t = rooms.count(room_id) ? rooms[room_id].topic : "";
      }
      info(room_id, "Topic: " + (t.empty() ? std::string("(none)") : t));
      return;
    }
    post([this, rid, arg] { api("PUT", "/rooms/" + rid + "/state/m.room.topic/", {{"topic", arg}}); });
    return;
  }
  if (cmd == "nick") {
    if (!need_arg()) return;
    post([this, arg] {
      api("PUT", "/profile/" + url_encode(user_id) + "/displayname", {{"displayname", arg}});
      info("", "Display name changed to " + arg);
    });
    return;
  }
  if (cmd == "invite" || cmd == "kick" || cmd == "ban" || cmd == "unban") {
    if (!need_room() || !need_arg()) return;
    std::string user = resolve_user(room_id, args[0]);
    if (user.empty()) {
      error(room_id, "Unknown user " + args[0]);
      return;
    }
    std::string reason = arg.size() > args[0].size() ? util::trim(arg.substr(args[0].size())) : "";
    post([this, rid, cmd, user, reason, room_id] {
      json body = {{"user_id", user}};
      if (!reason.empty()) body["reason"] = reason;
      api("POST", "/rooms/" + rid + "/" + cmd, body);
      info(room_id, cmd + ": " + user + " ok");
    });
    return;
  }
  if (cmd == "op" || cmd == "deop") {
    if (!need_room() || !need_arg()) return;
    std::string user = resolve_user(room_id, args[0]);
    int level = cmd == "deop" ? 0 : (args.size() > 1 ? atoi(args[1].c_str()) : 50);
    if (user.empty()) {
      error(room_id, "Unknown user " + args[0]);
      return;
    }
    post([this, rid, user, level, room_id] {
      json pl = api("GET", "/rooms/" + rid + "/state/m.room.power_levels/");
      pl["users"][user] = level;
      api("PUT", "/rooms/" + rid + "/state/m.room.power_levels/", pl);
      info(room_id, "Power level of " + user + " set to " + std::to_string(level));
    });
    return;
  }
  if (cmd == "names") {
    if (!need_room()) return;
    post([this, room_id] {
      ensure_members(room_id);
      std::string s;
      int n = 0;
      {
        std::lock_guard<std::mutex> l(mtx);
        for (auto &[u, m] : rooms[room_id].members) {
          s += (s.empty() ? "" : ", ") + (m.name.empty() ? u : m.name);
          n++;
        }
      }
      info(room_id, "Members (" + std::to_string(n) + "): " + s);
    });
    return;
  }
  if (cmd == "whois" || cmd == "devices") {
    std::string user = arg.empty() ? (cmd == "devices" ? user_id : "") : resolve_user(room_id, args[0]);
    if (user.empty()) {
      error(room_id, arg.empty() ? "/whois <user>" : "Unknown user " + args[0]);
      return;
    }
    post([this, user, room_id, cmd] {
      if (cmd == "whois") {
        try {
          json p = api("GET", "/profile/" + url_encode(user));
          info(room_id, user + ": " + p.value("displayname", "(no display name)"));
        } catch (const MatrixError &) {
          info(room_id, user + ": (profile not available)");
        }
      }
      if (!crypto) return;
      crypto->track_users({user});
      crypto->force_refresh(user);
      bool uv = crypto->user_verified(user);
      info(room_id, std::string("  identity: ") + (uv ? "verified ✓" : "not verified"));
      for (auto &d : crypto->devices_of(user)) {
        bool v = crypto->device_verified(user, d.device_id);
        info(room_id, std::string("  ") + (v ? "✓ " : "✗ ") + d.device_id + "  " +
                          (d.name.empty() ? "" : "\"" + d.name + "\" ") + "ed25519:" + d.ed +
                          (d.device_id == device_id && user == user_id ? "  (this session)" : ""));
      }
      if (!uv) info(room_id, "  /verify " + user + " to verify interactively");
    });
    return;
  }
  if (cmd == "accept" || cmd == "decline") {
    if (!need_room()) return;
    bool accept = cmd == "accept";
    post([this, rid, accept, room_id] {
      api("POST", accept ? "/join/" + rid : "/rooms/" + rid + "/leave", json::object());
      if (!accept) {
        std::lock_guard<std::mutex> l(mtx);
        rooms.erase(room_id);
      }
      info("", accept ? "Invite accepted" : "Invite declined");
    });
    return;
  }
  if (cmd == "create") {
    if (!need_arg()) return;
    bool pub = false, plain = false;
    std::string name;
    for (auto &a : args) {
      if (a == "--public") pub = true;
      else if (a == "--plain") plain = true;
      else name += (name.empty() ? "" : " ") + a;
    }
    post([this, name, pub, plain] {
      json body = {{"name", name}, {"preset", pub ? "public_chat" : "private_chat"}};
      if (!plain)
        body["initial_state"] = {{{"type", "m.room.encryption"},
                                  {"state_key", ""},
                                  {"content", {{"algorithm", MEGOLM_ALGO}}}}};
      json r = api("POST", "/createRoom", body);
      info("", "Created room " + name + " (" + r.value("room_id", "") + ")");
    });
    return;
  }
  if (cmd == "encrypt") {
    if (!need_room()) return;
    post([this, rid] {
      api("PUT", "/rooms/" + rid + "/state/m.room.encryption/", {{"algorithm", MEGOLM_ALGO}});
    });
    return;
  }
  if (cmd == "history") {
    if (need_room()) load_history(room_id);
    return;
  }
  if (cmd == "crypto" || cmd == "e2ee") {
    if (crypto) post([this] { crypto->status(); });
    return;
  }
  if (cmd == "verify") {
    if (!crypto) return;
    if (!args.empty() && (args[0] == "accept" || args[0] == "cancel")) {
      bool acc = args[0] == "accept";
      post([this, acc] {
        std::string txn = crypto->latest_verification();
        if (txn.empty()) {
          error("", "No active verification.");
          return;
        }
        if (acc) crypto->verify_accept(txn);
        else crypto->verify_cancel(txn);
      });
      return;
    }
    std::string user = args.empty() ? user_id : resolve_user(room_id, args[0]);
    if (user.empty()) {
      error(room_id, "Unknown user " + args[0]);
      return;
    }
    std::string device = args.size() > 1 ? args[1] : "";
    post([this, user, device] {
      std::string dm = user == user_id ? "" : find_dm(user);
      crypto->verify_request(user, device, dm);
    });
    return;
  }
  if (cmd == "recovery" || cmd == "recover") {
    if (!crypto) return;
    if (!arg.empty()) {
      post([this, arg] { crypto->recover(arg); });
      return;
    }
    UiRequest r;
    r.type = UiRequest::PROMPT;
    r.title = "Recovery key or passphrase";
    r.masked = true;
    r.on_submit = [this](const std::string &v) {
      if (!v.empty()) post([this, v] { crypto->recover(v); });
    };
    ui_request(std::move(r));
    return;
  }
  if (cmd == "bootstrap") {
    if (!crypto) return;
    bool reset = !args.empty() && args[0] == "reset";
    auto run = [this, reset](const std::string &pw) {
      post([this, pw, reset] { crypto->bootstrap(pw, reset); });
    };
    if (reset) {
      UiRequest d;
      d.type = UiRequest::DIALOG;
      d.title = "Reset cryptographic identity?";
      d.lines = {"This replaces your cross-signing keys, secret storage and key backup.",
                 "Other people will see that your identity changed, all your other",
                 "devices must be verified again, and keys only stored in the old",
                 "backup will be lost. Continue?"};
      d.options = {{'y', "Yes, reset"}, {'n', "Cancel"}};
      d.on_choice = [this, run](int k) {
        if (k != 'y') return;
        UiRequest p;
        p.type = UiRequest::PROMPT;
        p.title = "Password (empty if SSO)";
        p.on_submit = run;
        ui_request(std::move(p));
      };
      ui_request(std::move(d));
      return;
    }
    UiRequest p;
    p.type = UiRequest::PROMPT;
    p.title = "Password (empty if SSO)";
    p.on_submit = run;
    ui_request(std::move(p));
    return;
  }
  if (cmd == "backup") {
    if (!crypto) return;
    std::string sub = args.empty() ? "status" : args[0];
    if (sub == "restore") post([this] { crypto->backup_restore(); });
    else post([this] { crypto->backup_status(); });
    return;
  }
  if (cmd == "keys") {
    if (!crypto || args.size() < 2 || (args[0] != "export" && args[0] != "import")) {
      error(room_id, "usage: /keys export <file> | /keys import <file>");
      return;
    }
    std::string path = util::trim(arg.substr(args[0].size()));
    if (util::starts_with(path, "~/")) {
      const char *h = getenv("HOME");
      path = std::string(h ? h : "") + path.substr(1);
    }
    bool exp = args[0] == "export";
    UiRequest p;
    p.type = UiRequest::PROMPT;
    p.title = exp ? "Passphrase to protect the export" : "Passphrase of the key file";
    p.on_submit = [this, path, exp](const std::string &pw) {
      if (pw.empty()) {
        error("", "A passphrase is required.");
        return;
      }
      post([this, path, exp, pw] {
        if (exp) crypto->export_keys(path, pw);
        else crypto->import_keys(path, pw);
      });
    };
    ui_request(std::move(p));
    return;
  }
  if (cmd == "secrets") {
    if (crypto) {
      post([this] { crypto->request_secrets(); });
      info("", "Asked your other verified devices for the missing secrets.");
    }
    return;
  }
  if (cmd == "rekey") {
    if (!need_room() || !crypto) return;
    std::vector<std::pair<std::string, std::string>> missing;
    {
      std::lock_guard<std::mutex> l(mtx);
      std::set<std::string> seen;
      for (auto &t : rooms[room_id].timeline)
        if (t.kind == TimelineEvent::UTD && !t.session_id.empty() && seen.insert(t.session_id).second)
          missing.push_back({t.session_id, t.raw.is_null() ? "" : jobj(t.raw, "content").value("sender_key", "")});
    }
    info(room_id, "Requesting " + std::to_string(missing.size()) + " missing key(s)…");
    post([this, room_id, missing] {
      for (auto &[sid, sk] : missing) crypto->request_key(room_id, sid, sk, true);
    });
    return;
  }
  if (cmd == "logout") {
    UiRequest d;
    d.type = UiRequest::DIALOG;
    d.title = "Log out?";
    d.lines = {"This logs out this session and deletes its encryption keys.",
               "Make sure your keys are in the backup (/backup) or exported (/keys export)."};
    d.options = {{'y', "Log out"}, {'n', "Cancel"}};
    d.on_choice = [this](int k) {
      if (k != 'y') return;
      post([this] {
        logout();
        wipe_on_exit = true;
        info("", "Logged out. Press Ctrl-Q to quit; the local session data will be deleted.");
      });
    };
    ui_request(std::move(d));
    return;
  }
  error(room_id, "Unknown command /" + cmd + " (see /help)");
}
