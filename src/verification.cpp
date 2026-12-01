// Interactive SAS (emoji / decimal) verification, to-device and in-room.
#include <algorithm>
#include <cstdlib>
#include <cstring>

#include "client.h"
#include "crypto.h"

namespace {

struct SasEmoji {
  const char *emoji, *name;
};

const SasEmoji EMOJI[64] = {
    {"🐶", "Dog"},       {"🐱", "Cat"},        {"🦁", "Lion"},       {"🐎", "Horse"},
    {"🦄", "Unicorn"},   {"🐷", "Pig"},        {"🐘", "Elephant"},   {"🐰", "Rabbit"},
    {"🐼", "Panda"},     {"🐓", "Rooster"},    {"🐧", "Penguin"},    {"🐢", "Turtle"},
    {"🐟", "Fish"},      {"🐙", "Octopus"},    {"🦋", "Butterfly"},  {"🌷", "Flower"},
    {"🌳", "Tree"},      {"🌵", "Cactus"},     {"🍄", "Mushroom"},   {"🌏", "Globe"},
    {"🌙", "Moon"},      {"☁️", "Cloud"},       {"🔥", "Fire"},       {"🍌", "Banana"},
    {"🍎", "Apple"},     {"🍓", "Strawberry"}, {"🌽", "Corn"},       {"🍕", "Pizza"},
    {"🎂", "Cake"},      {"❤️", "Heart"},       {"😀", "Smiley"},     {"🤖", "Robot"},
    {"🎩", "Hat"},       {"👓", "Glasses"},    {"🔧", "Spanner"},    {"🎅", "Santa"},
    {"👍", "Thumbs Up"}, {"☂️", "Umbrella"},    {"⌛", "Hourglass"},  {"⏰", "Clock"},
    {"🎁", "Gift"},      {"💡", "Light Bulb"}, {"📕", "Book"},       {"✏️", "Pencil"},
    {"📎", "Paperclip"}, {"✂️", "Scissors"},    {"🔒", "Lock"},       {"🔑", "Key"},
    {"🔨", "Hammer"},    {"☎️", "Telephone"},   {"🏁", "Flag"},       {"🚂", "Train"},
    {"🚲", "Bicycle"},   {"✈️", "Aeroplane"},   {"🚀", "Rocket"},     {"🏆", "Trophy"},
    {"⚽", "Ball"},      {"🎸", "Guitar"},     {"🎺", "Trumpet"},    {"🔔", "Bell"},
    {"⚓", "Anchor"},    {"🎧", "Headphones"}, {"📁", "Folder"},     {"📌", "Pin"},
};

const char *const MAC_V2 = "hkdf-hmac-sha256.v2";
const char *const MAC_V1 = "hkdf-hmac-sha256";
const char *const KAP = "curve25519-hkdf-sha256";

bool has(const json &arr, const std::string &v) {
  if (!arr.is_array()) return false;
  for (auto &x : arr)
    if (x.is_string() && x == v) return true;
  return false;
}

}  // namespace

Verification *Crypto::verif(const std::string &txn) {
  auto it = verifs_.find(txn);
  return it == verifs_.end() ? nullptr : it->second.get();
}

std::string Crypto::latest_verification() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  return verifs_.count(last_verif_) ? last_verif_ : "";
}

void Crypto::verif_send(Verification &v, const std::string &type, json content) {
  v.updated = util::now_ms();
  if (!v.room_id.empty()) {
    content["m.relates_to"] = {{"rel_type", "m.reference"}, {"event_id", v.txn}};
    c_.send_event(v.room_id, type, content);
    return;
  }
  content["transaction_id"] = v.txn;
  json msgs;
  if (!v.device.empty()) {
    msgs[v.user][v.device] = content;
  } else {
    for (auto &d : v.requested_devices) msgs[v.user][d] = content;
  }
  send_to_device(type, msgs);
}

void Crypto::verify_request(const std::string &user, const std::string &device,
                            const std::string &dm_room) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  force_refresh(user);
  auto v = std::make_unique<Verification>();
  v->user = user;
  v->we_requested = true;
  v->updated = util::now_ms();
  json methods = {"m.sas.v1"};
  if (!dm_room.empty() && user != c_.user_id) {
    v->room_id = dm_room;
    json content = {{"msgtype", "m.key.verification.request"},
                    {"body", c_.user_id + " is requesting to verify your key, but your client "
                                          "does not support in-chat verification."},
                    {"from_device", c_.device_id},
                    {"methods", methods},
                    {"to", user}};
    std::string eid = c_.send_event(dm_room, "m.room.message", content);
    v->txn = eid;
  } else {
    v->txn = util::random_id(24);
    for (auto &d : devices_of(user)) {
      if (user == c_.user_id && d.device_id == c_.device_id) continue;
      if (!device.empty() && d.device_id != device) continue;
      v->requested_devices.insert(d.device_id);
    }
    if (v->requested_devices.empty()) {
      c_.error("", "No devices found to verify for " + user +
                       (device.empty() ? "" : " (device " + device + ")"));
      return;
    }
    verif_send(*v, "m.key.verification.request",
               {{"from_device", c_.device_id},
                {"methods", methods},
                {"timestamp", util::now_ms()}});
  }
  c_.info("", "Verification request sent to " + user +
                  (device.empty() ? "" : " (" + device + ")") +
                  ". Accept it on the other device.");
  last_verif_ = v->txn;
  verifs_[v->txn] = std::move(v);
}

void Crypto::verify_accept(const std::string &txn) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Verification *v = verif(txn);
  if (!v || v->state != Verification::REQUESTED || v->we_requested) {
    c_.error("", "No pending incoming verification request.");
    return;
  }
  v->state = Verification::READY;
  verif_send(*v, "m.key.verification.ready",
             {{"from_device", c_.device_id}, {"methods", {"m.sas.v1"}}});
  c_.info("", "Accepted verification with " + v->user + ". Waiting for the other side to "
                                                        "start emoji verification…");
}

void Crypto::verify_cancel(const std::string &txn_ref, const std::string &code,
                           const std::string &reason_ref) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  // Copies: callers often pass references into the Verification we erase below.
  const std::string txn = txn_ref, reason = reason_ref;
  Verification *v = verif(txn);
  if (!v) return;
  try {
    verif_send(*v, "m.key.verification.cancel", {{"code", code}, {"reason", reason}});
  } catch (const std::exception &e) {
    util::log("cancel send failed: %s", e.what());
  }
  c_.error("", "Verification with " + v->user + " cancelled: " + reason);
  UiRequest close;
  close.type = UiRequest::CLOSE_DIALOG;
  close.id = "verif-" + txn;
  c_.ui_request(std::move(close));
  verifs_.erase(txn);
}

void Crypto::verif_start_sas(Verification &v) {
  v.sas = std::make_unique<OSas>();
  std::string rnd = util::random_bytes(olm_create_sas_random_length(v.sas->get()));
  olm_check(olm_create_sas(v.sas->get(), &rnd[0], rnd.size()), "create_sas", v.sas->error());
  v.our_key.assign(olm_sas_pubkey_length(v.sas->get()), '\0');
  olm_check(olm_sas_get_pubkey(v.sas->get(), &v.our_key[0], v.our_key.size()), "sas_pubkey",
            v.sas->error());
  json content = {{"from_device", c_.device_id},
                  {"method", "m.sas.v1"},
                  {"key_agreement_protocols", {KAP}},
                  {"hashes", {"sha256"}},
                  {"message_authentication_codes", {MAC_V2, MAC_V1}},
                  {"short_authentication_string", {"decimal", "emoji"}}};
  // The start content (as sent, incl. transaction id / relation) feeds the commitment.
  if (v.room_id.empty()) content["transaction_id"] = v.txn;
  else content["m.relates_to"] = {{"rel_type", "m.reference"}, {"event_id", v.txn}};
  v.start_content = content;
  v.we_started = true;
  v.state = Verification::STARTED;
  verif_send(v, "m.key.verification.start", content);
}

std::string Crypto::verif_calc_mac(Verification &v, const std::string &input,
                                   const std::string &info) {
  std::string out(olm_sas_mac_length(v.sas->get()), '\0');
  size_t rc = v.mac_method == MAC_V2
                  ? olm_sas_calculate_mac_fixed_base64(v.sas->get(), input.data(), input.size(),
                                                       info.data(), info.size(), &out[0],
                                                       out.size())
                  : olm_sas_calculate_mac(v.sas->get(), input.data(), input.size(), info.data(),
                                          info.size(), &out[0], out.size());
  olm_check(rc, "sas_mac", v.sas->error());
  out.resize(strlen(out.c_str()));
  return out;
}

void Crypto::verif_show_sas(Verification &v) {
  std::string su, sd, sk, au, ad, ak;
  if (v.we_started) {
    su = c_.user_id, sd = c_.device_id, sk = v.our_key;
    au = v.user, ad = v.device, ak = v.their_key;
  } else {
    su = v.user, sd = v.device, sk = v.their_key;
    au = c_.user_id, ad = c_.device_id, ak = v.our_key;
  }
  std::string info = "MATRIX_KEY_VERIFICATION_SAS|" + su + "|" + sd + "|" + sk + "|" + au + "|" +
                     ad + "|" + ak + "|" + v.txn;
  unsigned char b[6];
  olm_check(olm_sas_generate_bytes(v.sas->get(), info.data(), info.size(), b, 6), "sas_bytes",
            v.sas->error());
  uint64_t n = 0;
  for (int i = 0; i < 6; i++) n = (n << 8) | b[i];
  std::string emoji_line, names_line;
  for (int i = 0; i < 7; i++) {
    const SasEmoji &e = EMOJI[(n >> (42 - 6 * i)) & 63];
    emoji_line += std::string(e.emoji) + "   ";
    names_line += std::string(e.name) + (i < 6 ? ", " : "");
  }
  int d1 = ((b[0] << 5) | (b[1] >> 3)) + 1000;
  int d2 = (((b[1] & 0x7) << 10) | (b[2] << 2) | (b[3] >> 6)) + 1000;
  int d3 = (((b[3] & 0x3f) << 7) | (b[4] >> 1)) + 1000;
  v.state = Verification::SAS_SHOWN;

  UiRequest r;
  r.type = UiRequest::DIALOG;
  r.id = "verif-" + v.txn;
  r.title = "Verify " + v.user + " (" + v.device + ")";
  r.lines = {"Compare with the other device. Do they show the same emoji, in this order?", "",
             "   " + emoji_line, "   " + names_line, "",
             "   Numbers: " + std::to_string(d1) + " " + std::to_string(d2) + " " +
                 std::to_string(d3)};
  r.options = {{'y', "They match"}, {'n', "They don't match"}};
  std::string txn = v.txn;
  Client *cl = &c_;
  r.on_choice = [cl, txn](int key) {
    cl->post([cl, txn, key] { cl->crypto->verify_confirm(txn, key == 'y'); });
  };
  c_.ui_request(std::move(r));
  c_.info("", "Emoji: " + emoji_line + " (" + names_line + ")");
}

void Crypto::verify_confirm(const std::string &txn, bool match) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  Verification *v = verif(txn);
  if (!v || v->state != Verification::SAS_SHOWN) return;
  if (!match) {
    verify_cancel(txn, "m.mismatched_sas", "The emoji did not match");
    return;
  }
  v->state = Verification::CONFIRMED;
  verif_send_mac(*v);
  if (!v->their_mac.is_null()) verif_check_mac(*v);
  else c_.info("", "Waiting for " + v->user + " to confirm…");
}

void Crypto::verif_send_mac(Verification &v) {
  std::string base = "MATRIX_KEY_VERIFICATION_MAC" + c_.user_id + c_.device_id + v.user +
                     v.device + v.txn;
  std::map<std::string, std::string> keys;
  keys["ed25519:" + c_.device_id] = ed_;
  auto &me = users_[c_.user_id];
  if (!me.master_pub.empty() && own_master_trusted()) keys["ed25519:" + me.master_pub] = me.master_pub;
  json mac = json::object();
  std::string ids;
  for (auto &[kid, key] : keys) {  // std::map: sorted
    mac[kid] = verif_calc_mac(v, key, base + kid);
    ids += (ids.empty() ? "" : ",") + kid;
  }
  verif_send(v, "m.key.verification.mac",
             {{"mac", mac}, {"keys", verif_calc_mac(v, ids, base + "KEY_IDS")}});
  v.mac_sent = true;
}

void Crypto::verif_check_mac(Verification &v) {
  std::string base = "MATRIX_KEY_VERIFICATION_MAC" + v.user + v.device + c_.user_id +
                     c_.device_id + v.txn;
  json macs = v.their_mac.value("mac", json::object());
  std::vector<std::string> ids;
  for (auto &[kid, m] : macs.items()) ids.push_back(kid);
  std::sort(ids.begin(), ids.end());
  std::string joined;
  for (auto &k : ids) joined += (joined.empty() ? "" : ",") + k;
  if (verif_calc_mac(v, joined, base + "KEY_IDS") != v.their_mac.value("keys", "")) {
    verify_cancel(v.txn, "m.key_mismatch", "Key list MAC mismatch");
    return;
  }
  refresh_outdated();
  auto &uk = users_[v.user];
  bool dev_ok = false, master_ok = false;
  for (auto &kid : ids) {
    std::string keyname = kid.substr(kid.find(':') + 1);
    std::string pub;
    bool is_dev = false;
    if (keyname == v.device) {
      Device *d = find_device(v.user, v.device);
      if (!d) continue;
      pub = d->ed;
      is_dev = true;
    } else if (keyname == uk.master_pub) {
      pub = uk.master_pub;
    } else {
      continue;  // unknown key, ignore
    }
    if (verif_calc_mac(v, pub, base + kid) != macs[kid].get<std::string>()) {
      verify_cancel(v.txn, "m.key_mismatch", "Key MAC mismatch for " + kid);
      return;
    }
    (is_dev ? dev_ok : master_ok) = true;
  }
  if (!dev_ok && !master_ok) {
    verify_cancel(v.txn, "m.key_mismatch", "No known keys were verified");
    return;
  }
  v.their_mac_ok = true;
  std::string msg = "Verified " + v.user + " (" + v.device + ")";
  if (dev_ok) {
    if (Device *d = find_device(v.user, v.device)) d->local_verified = true;
  }
  if (v.user == c_.user_id) {
    if (master_ok) {
      trusted_master_ = uk.master_pub;
      c_.store.set("trusted_master", trusted_master_);
    }
    if (dev_ok && !xs_self_.empty()) {
      // Cross-sign the other device with our self-signing key.
      try {
        Device *d = find_device(v.user, v.device);
        json dk = d->keys;
        json unsig = dk;
        unsig.erase("signatures");
        unsig.erase("unsigned");
        json signed_dk = unsig;
        signed_dk["signatures"] = dk.value("signatures", json::object());
        signed_dk["signatures"][c_.user_id]["ed25519:" + pk_signing_pubkey(xs_self_)] =
            pk_sign(xs_self_, util::canonical(unsig));
        json body;
        body[c_.user_id][v.device] = signed_dk;
        c_.api("POST", "/keys/signatures/upload", body);
      } catch (const std::exception &e) {
        c_.error("", std::string("Could not cross-sign the device: ") + e.what());
      }
    }
  } else if (master_ok) {
    if (!xs_user_.empty()) {
      try {
        sign_user(v.user);
        msg += " and signed their identity";
      } catch (const std::exception &e) {
        c_.error("", std::string("Could not sign the user: ") + e.what());
      }
    } else {
      uk.local_master = uk.master_pub;
    }
  }
  save_user(v.user);
  for (auto &[u, k] : users_) compute_flags(u, k);
  update_trust_cache();
  c_.info("", msg + " ✓");
  verif_send(v, "m.key.verification.done", json::object());
  v.done_sent = true;
  v.state = Verification::DONE;
  if (v.their_done) verif_finish(v);
}

void Crypto::verif_finish(Verification &v) {
  UiRequest close;
  close.type = UiRequest::CLOSE_DIALOG;
  close.id = "verif-" + v.txn;
  c_.ui_request(std::move(close));
  bool own = v.user == c_.user_id;
  std::string txn = v.txn;
  verifs_.erase(txn);
  if (own) {
    // Now that the other device trusts us, ask it for the secrets we lack.
    try {
      request_secrets();
      force_refresh(c_.user_id);
    } catch (const std::exception &e) {
      util::log("secret request failed: %s", e.what());
    }
  }
}

void Crypto::verification_event(const std::string &sender, const std::string &type,
                                const json &content, const std::string &room_id,
                                const std::string &event_id) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  std::string txn;
  if (room_id.empty()) {
    txn = content.value("transaction_id", "");
  } else if (type == "m.key.verification.request") {
    txn = event_id;
  } else if (content.contains("m.relates_to")) {
    txn = jobj(content, "m.relates_to").value("event_id", "");
  }
  if (txn.empty()) return;
  std::string from_device = content.value("from_device", "");
  Verification *v = verif(txn);

  // In-room events from ourselves are echoes or handled by another of our devices.
  if (!room_id.empty() && sender == c_.user_id) {
    if (v && !v->we_requested && from_device != c_.device_id &&
        (type == "m.key.verification.ready" || type == "m.key.verification.start")) {
      verifs_.erase(txn);
      UiRequest close;
      close.type = UiRequest::CLOSE_DIALOG;
      close.id = "verif-" + txn;
      c_.ui_request(std::move(close));
    }
    return;
  }

  util::log("verification %s from %s (txn %s)", type.c_str(), sender.c_str(), txn.c_str());

  if (type == "m.key.verification.request") {
    if (!room_id.empty() && content.value("to", "") != c_.user_id) return;
    if (room_id.empty()) {
      int64_t ts = content.value("timestamp", (int64_t)0);
      if (std::llabs(util::now_ms() - ts) > 10 * 60 * 1000) return;  // stale
    }
    if (!has(jarr(content, "methods"), "m.sas.v1")) return;
    auto nv = std::make_unique<Verification>();
    nv->txn = txn;
    nv->user = sender;
    nv->device = from_device;
    nv->room_id = room_id;
    nv->updated = util::now_ms();
    verifs_[txn] = std::move(nv);
    last_verif_ = txn;
    try {
      users_[sender];
      force_refresh(sender);
    } catch (...) {
    }
    Device *d = find_device(sender, from_device);
    std::string who = sender + " (" + (d && !d->name.empty() ? d->name + ", " : "") +
                      from_device + ")";
    UiRequest r;
    r.type = UiRequest::DIALOG;
    r.id = "verif-" + txn;
    r.title = "Verification request";
    r.lines = {who + " wants to verify " +
                   (sender == c_.user_id ? std::string("this session.") : std::string("you.")),
               "", "Accept and compare emoji?"};
    r.options = {{'a', "Accept"}, {'d', "Decline"}};
    Client *cl = &c_;
    r.on_choice = [cl, txn](int key) {
      cl->post([cl, txn, key] {
        if (key == 'a') cl->crypto->verify_accept(txn);
        else cl->crypto->verify_cancel(txn, "m.user", "Declined");
      });
    };
    c_.ui_request(std::move(r));
    c_.info("", "Verification request from " + who + ". /verify accept or /verify cancel");
    return;
  }

  if (type == "m.key.verification.cancel") {
    if (!v) return;
    c_.error("", "Verification with " + v->user + " cancelled by them: " +
                     content.value("reason", content.value("code", "")));
    UiRequest close;
    close.type = UiRequest::CLOSE_DIALOG;
    close.id = "verif-" + txn;
    c_.ui_request(std::move(close));
    verifs_.erase(txn);
    return;
  }

  if (type == "m.key.verification.start" && !v) {
    // Legacy flow: start without a request.
    auto nv = std::make_unique<Verification>();
    nv->txn = txn;
    nv->user = sender;
    nv->device = from_device;
    nv->room_id = room_id;
    nv->state = Verification::READY;
    v = nv.get();
    verifs_[txn] = std::move(nv);
    last_verif_ = txn;
    force_refresh(sender);
  }
  if (!v || v->user != sender) return;
  v->updated = util::now_ms();

  try {
    if (type == "m.key.verification.ready") {
      if (!v->we_requested || v->state != Verification::REQUESTED) return;
      if (v->room_id.empty()) {
        v->device = from_device;
        // Tell the other devices we asked that someone else took it.
        json msgs;
        for (auto &d : v->requested_devices)
          if (d != from_device)
            msgs[v->user][d] = {{"transaction_id", txn},
                                {"code", "m.accepted"},
                                {"reason", "Verification accepted by another device"}};
        if (!msgs.empty()) send_to_device("m.key.verification.cancel", msgs);
      } else {
        v->device = from_device;
      }
      if (!has(jarr(content, "methods"), "m.sas.v1")) {
        verify_cancel(txn, "m.unknown_method", "No common verification method");
        return;
      }
      v->state = Verification::READY;
      verif_start_sas(*v);
      return;
    }

    if (type == "m.key.verification.start") {
      if (content.value("method", "") != "m.sas.v1") {
        verify_cancel(txn, "m.unknown_method", "Only emoji verification is supported");
        return;
      }
      if (v->we_started) {
        // Both sides started: the lexicographically smaller user/device wins.
        std::string ours = c_.user_id + "|" + c_.device_id;
        std::string theirs = v->user + "|" + from_device;
        if (ours < theirs) return;  // keep our start, ignore theirs
        v->we_started = false;
      }
      if (v->device.empty()) v->device = from_device;
      json macs = jarr(content, "message_authentication_codes");
      if (!has(jarr(content, "key_agreement_protocols"), KAP) ||
          !has(jarr(content, "hashes"), "sha256") ||
          (!has(macs, MAC_V2) && !has(macs, MAC_V1))) {
        verify_cancel(txn, "m.unknown_method", "Unsupported SAS parameters");
        return;
      }
      json sas_types = json::array();
      for (const char *t : {"decimal", "emoji"})
        if (has(jarr(content, "short_authentication_string"), t))
          sas_types.push_back(t);
      v->mac_method = has(macs, MAC_V2) ? MAC_V2 : MAC_V1;
      v->start_content = content;
      v->sas = std::make_unique<OSas>();
      std::string rnd = util::random_bytes(olm_create_sas_random_length(v->sas->get()));
      olm_check(olm_create_sas(v->sas->get(), &rnd[0], rnd.size()), "create_sas",
                v->sas->error());
      v->our_key.assign(olm_sas_pubkey_length(v->sas->get()), '\0');
      olm_check(olm_sas_get_pubkey(v->sas->get(), &v->our_key[0], v->our_key.size()),
                "sas_pubkey", v->sas->error());
      std::string commitment =
          util::b64_encode(util::sha256(v->our_key + util::canonical(content)));
      v->state = Verification::STARTED;
      verif_send(*v, "m.key.verification.accept",
                 {{"method", "m.sas.v1"},
                  {"key_agreement_protocol", KAP},
                  {"hash", "sha256"},
                  {"message_authentication_code", v->mac_method},
                  {"short_authentication_string", sas_types},
                  {"commitment", commitment}});
      return;
    }

    if (type == "m.key.verification.accept") {
      if (!v->we_started || v->state != Verification::STARTED) return;
      v->commitment = content.value("commitment", "");
      v->mac_method = content.value("message_authentication_code", "");
      if (v->mac_method != MAC_V2 && v->mac_method != MAC_V1) {
        verify_cancel(txn, "m.unknown_method", "Unsupported MAC method");
        return;
      }
      v->state = Verification::KEYS;
      verif_send(*v, "m.key.verification.key", {{"key", v->our_key}});
      return;
    }

    if (type == "m.key.verification.key") {
      if (!v->sas || !v->their_key.empty()) return;
      v->their_key = content.value("key", "");
      if (v->we_started) {
        std::string expect =
            util::b64_encode(util::sha256(v->their_key + util::canonical(v->start_content)));
        if (expect != v->commitment) {
          verify_cancel(txn, "m.mismatched_commitment", "Commitment mismatch");
          return;
        }
      }
      std::string k = v->their_key;
      olm_check(olm_sas_set_their_key(v->sas->get(), &k[0], k.size()), "sas_set_key",
                v->sas->error());
      if (!v->we_started) verif_send(*v, "m.key.verification.key", {{"key", v->our_key}});
      verif_show_sas(*v);
      return;
    }

    if (type == "m.key.verification.mac") {
      v->their_mac = content;
      if (v->state == Verification::CONFIRMED) verif_check_mac(*v);
      return;
    }

    if (type == "m.key.verification.done") {
      v->their_done = true;
      if (v->done_sent) verif_finish(*v);
      return;
    }
  } catch (const std::exception &e) {
    util::log("verification error: %s", e.what());
    verify_cancel(txn, "m.unexpected_message", e.what());
  }
}
