#include "crypto.h"

#include "client.h"

const char *const OLM_ALGO = "m.olm.v1.curve25519-aes-sha2";
const char *const MEGOLM_ALGO = "m.megolm.v1.aes-sha2";
const char *const BACKUP_ALGO = "m.megolm_backup.v1.curve25519-aes-sha2";

using util::b64_encode;
using util::now_ms;

namespace {

std::string session_id_of(OSession &s) {
  std::string id(olm_session_id_length(s.get()), '\0');
  olm_check(olm_session_id(s.get(), &id[0], id.size()), "session_id", s.error());
  return id;
}

std::string inbound_id_of(OInbound &s) {
  std::string id(olm_inbound_group_session_id_length(s.get()), '\0');
  olm_check(olm_inbound_group_session_id(s.get(), reinterpret_cast<uint8_t *>(&id[0]), id.size()),
            "group_session_id", s.error());
  return id;
}

std::string outbound_id_of(OOutbound &s) {
  std::string id(olm_outbound_group_session_id_length(s.get()), '\0');
  olm_check(olm_outbound_group_session_id(s.get(), reinterpret_cast<uint8_t *>(&id[0]), id.size()),
            "outbound_id", s.error());
  return id;
}

std::string outbound_key_of(OOutbound &s) {
  std::string k(olm_outbound_group_session_key_length(s.get()), '\0');
  olm_check(olm_outbound_group_session_key(s.get(), reinterpret_cast<uint8_t *>(&k[0]), k.size()),
            "outbound_key", s.error());
  return k;
}

std::string olm_decrypt_msg(OSession &s, size_t type, const std::string &body) {
  std::string b1 = body;
  size_t max = olm_decrypt_max_plaintext_length(s.get(), type, &b1[0], b1.size());
  olm_check(max, "decrypt", s.error());
  std::string b2 = body, out(max, '\0');
  size_t n = olm_decrypt(s.get(), type, &b2[0], b2.size(), &out[0], out.size());
  olm_check(n, "decrypt", s.error());
  out.resize(n);
  return out;
}

std::string first_key_value(const json &keys_obj) {
  if (!keys_obj.is_object() || !keys_obj.contains("keys") || !keys_obj["keys"].is_object() ||
      keys_obj["keys"].empty())
    return "";
  auto it = keys_obj["keys"].begin();
  return it.value().is_string() ? it.value().get<std::string>() : "";
}

std::string key_of(const std::string &room, const std::string &sid) { return room + "|" + sid; }

}  // namespace

Crypto::Crypto(Client &c) : c_(c) {}
Crypto::~Crypto() = default;

// ---------------------------------------------------------------------------
// account
// ---------------------------------------------------------------------------

void Crypto::load_or_create() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  auto pk = c_.store.get("pickle_key");
  if (!pk) {
    pk = b64_encode(util::random_bytes(32));
    c_.store.set("pickle_key", *pk);
  }
  pickle_key_ = *pk;
  account_ = std::make_unique<OAccount>();
  auto p = c_.store.get("olm_account");
  if (p) {
    unpickle(*account_, pickle_key_, *p);
  } else {
    std::string rnd = util::random_bytes(olm_create_account_random_length(account_->get()));
    olm_check(olm_create_account(account_->get(), &rnd[0], rnd.size()), "create_account",
              account_->error());
    save_account();
    c_.store.set("keys_uploaded", "0");
  }
  std::string ik(olm_account_identity_keys_length(account_->get()), '\0');
  olm_check(olm_account_identity_keys(account_->get(), &ik[0], ik.size()), "identity_keys",
            account_->error());
  json ikj = json::parse(ik);
  curve_ = ikj["curve25519"];
  ed_ = ikj["ed25519"];

  for (auto &row : c_.store.all_user_keys()) {
    UserKeys uk;
    try {
      json d = json::parse(row.data);
      uk.master = d.value("master", json());
      uk.self_signing = d.value("self_signing", json());
      uk.user_signing = d.value("user_signing", json());
      uk.local_master = d.value("local_master", "");
      for (auto &[id, dj] : jobj(d, "devices").items()) {
        Device dev;
        dev.user_id = row.user_id;
        dev.device_id = id;
        dev.keys = dj["keys"];
        dev.curve = dj.value("curve", "");
        dev.ed = dj.value("ed", "");
        dev.name = dj.value("name", "");
        dev.local_verified = dj.value("local_verified", false);
        uk.devices[id] = dev;
      }
    } catch (...) {
      continue;
    }
    uk.outdated = row.outdated;
    users_[row.user_id] = std::move(uk);
  }

  auto sec = [&](const char *k) {
    auto v = c_.store.get(k);
    return v ? util::b64_decode(*v) : std::string();
  };
  xs_master_ = sec("xs_master");
  xs_self_ = sec("xs_self");
  xs_user_ = sec("xs_user");
  backup_key_ = sec("backup_key");
  trusted_master_ = c_.store.get("trusted_master").value_or("");

  users_[c_.user_id];  // always track ourselves
  for (auto &[u, uk] : users_) compute_flags(u, uk);
  update_trust_cache();
}

void Crypto::save_account() { c_.store.set("olm_account", pickle(*account_, pickle_key_)); }

std::string Crypto::sign(const std::string &msg) {
  std::string sig(olm_account_signature_length(account_->get()), '\0');
  olm_check(olm_account_sign(account_->get(), msg.data(), msg.size(), &sig[0], sig.size()),
            "sign", account_->error());
  return sig;
}

json Crypto::device_keys() {
  json dk = {{"user_id", c_.user_id},
             {"device_id", c_.device_id},
             {"algorithms", {OLM_ALGO, MEGOLM_ALGO}},
             {"keys",
              {{"curve25519:" + c_.device_id, curve_}, {"ed25519:" + c_.device_id, ed_}}}};
  dk["signatures"][c_.user_id]["ed25519:" + c_.device_id] = sign(util::canonical(dk));
  return dk;
}

void Crypto::maintain_keys(int otk_count, bool fallback_missing) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  json body = json::object();
  if (c_.store.get("keys_uploaded").value_or("0") != "1") body["device_keys"] = device_keys();

  auto unpublished = [&]() {
    std::string s(olm_account_one_time_keys_length(account_->get()), '\0');
    olm_check(olm_account_one_time_keys(account_->get(), &s[0], s.size()), "otks",
              account_->error());
    return json::parse(s)["curve25519"];
  };
  json otks = unpublished();
  size_t max = olm_account_max_number_of_one_time_keys(account_->get());
  int want = (int)max / 2 - std::max(otk_count, 0) - (int)otks.size();
  if (otk_count >= 0 && want > 0) {
    std::string rnd = util::random_bytes(
        olm_account_generate_one_time_keys_random_length(account_->get(), want));
    olm_check(olm_account_generate_one_time_keys(account_->get(), want, &rnd[0], rnd.size()),
              "generate_otks", account_->error());
    save_account();
    otks = unpublished();
  }
  for (auto &[id, key] : otks.items()) {
    json o = {{"key", key}};
    o["signatures"][c_.user_id]["ed25519:" + c_.device_id] = sign(util::canonical(o));
    body["one_time_keys"]["signed_curve25519:" + id] = o;
  }
  if (fallback_missing) {
    std::string rnd =
        util::random_bytes(olm_account_generate_fallback_key_random_length(account_->get()));
    olm_check(olm_account_generate_fallback_key(account_->get(), &rnd[0], rnd.size()),
              "fallback", account_->error());
    save_account();
  }
  {
    std::string s(olm_account_unpublished_fallback_key_length(account_->get()), '\0');
    olm_check(olm_account_unpublished_fallback_key(account_->get(), &s[0], s.size()),
              "fallback_key", account_->error());
    json fb = json::parse(s)["curve25519"];
    for (auto &[id, key] : fb.items()) {
      json o = {{"key", key}, {"fallback", true}};
      o["signatures"][c_.user_id]["ed25519:" + c_.device_id] = sign(util::canonical(o));
      body["fallback_keys"]["signed_curve25519:" + id] = o;
    }
  }
  if (body.empty()) return;
  c_.api("POST", "/keys/upload", body);
  olm_account_mark_keys_as_published(account_->get());
  save_account();
  c_.store.set("keys_uploaded", "1");
  util::log("uploaded keys: %zu otks", body.value("one_time_keys", json::object()).size());
}

// ---------------------------------------------------------------------------
// device tracking & trust
// ---------------------------------------------------------------------------

bool Crypto::verify_obj(const json &obj, const std::string &user, const std::string &key_id,
                        const std::string &pubkey) {
  if (pubkey.empty() || !obj.is_object()) return false;
  auto sigs = obj.find("signatures");
  if (sigs == obj.end() || !sigs->contains(user) || !(*sigs)[user].contains(key_id)) return false;
  std::string sig = (*sigs)[user][key_id];
  json copy = obj;
  copy.erase("signatures");
  copy.erase("unsigned");
  return ed25519_verify(pubkey, util::canonical(copy), sig);
}

void Crypto::compute_flags(const std::string &user, UserKeys &uk) {
  uk.master_pub = first_key_value(uk.master);
  uk.ssk_pub = first_key_value(uk.self_signing);
  uk.usk_pub = first_key_value(uk.user_signing);
  uk.ssk_valid = !uk.ssk_pub.empty() &&
                 verify_obj(uk.self_signing, user, "ed25519:" + uk.master_pub, uk.master_pub);
  uk.usk_valid = !uk.usk_pub.empty() &&
                 verify_obj(uk.user_signing, user, "ed25519:" + uk.master_pub, uk.master_pub);
  for (auto &[id, d] : uk.devices)
    d.cross_signed = uk.ssk_valid && verify_obj(d.keys, user, "ed25519:" + uk.ssk_pub, uk.ssk_pub);
  uk.master_signed_by_me = false;
  if (user != c_.user_id) {
    auto it = users_.find(c_.user_id);
    if (it != users_.end() && it->second.usk_valid)
      uk.master_signed_by_me = verify_obj(uk.master, c_.user_id, "ed25519:" + it->second.usk_pub,
                                          it->second.usk_pub);
  }
}

void Crypto::save_user(const std::string &user) {
  auto &uk = users_[user];
  json d = {{"master", uk.master},
            {"self_signing", uk.self_signing},
            {"user_signing", uk.user_signing},
            {"local_master", uk.local_master},
            {"devices", json::object()}};
  for (auto &[id, dev] : uk.devices)
    d["devices"][id] = {{"keys", dev.keys},
                        {"curve", dev.curve},
                        {"ed", dev.ed},
                        {"name", dev.name},
                        {"local_verified", dev.local_verified}};
  c_.store.save_user_keys({user, d.dump(), uk.outdated});
}

void Crypto::track_users(const std::vector<std::string> &users) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  for (auto &u : users) {
    if (users_.count(u)) continue;
    users_[u].outdated = true;
    save_user(u);
  }
}

void Crypto::force_refresh(const std::string &user) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  users_[user].outdated = true;
  refresh_outdated();
}

void Crypto::on_device_lists(const json &dl) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  for (auto &u : jarr(dl, "changed")) {
    std::string uid = u;
    auto it = users_.find(uid);
    if (it != users_.end()) {
      it->second.outdated = true;
      save_user(uid);
    }
  }
}

void Crypto::keys_changes_since(const std::string &from, const std::string &to) {
  if (from.empty() || to.empty() || from == to) return;
  try {
    json r = c_.api("GET", "/keys/changes?from=" + util::url_encode(from) +
                               "&to=" + util::url_encode(to));
    on_device_lists(r);
  } catch (const std::exception &e) {
    // Token may be too old; just refresh everyone.
    std::lock_guard<std::recursive_mutex> l(mtx_);
    for (auto &[u, uk] : users_) uk.outdated = true;
  }
}

void Crypto::refresh_outdated() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  std::vector<std::string> todo;
  for (auto &[u, uk] : users_)
    if (uk.outdated) todo.push_back(u);
  if (todo.empty()) return;
  bool me_changed = false;
  for (size_t i = 0; i < todo.size(); i += 100) {
    json q = {{"device_keys", json::object()}, {"timeout", 10000}};
    for (size_t k = i; k < std::min(todo.size(), i + 100); k++)
      q["device_keys"][todo[k]] = json::array();
    json r = c_.api("POST", "/keys/query", q, 60);
    for (size_t k = i; k < std::min(todo.size(), i + 100); k++) {
      const std::string &u = todo[k];
      auto &uk = users_[u];
      if (r.contains("failures") && r["failures"].contains(util::server_of(u))) continue;
      std::map<std::string, Device> fresh;
      for (auto &[id, dk] : jobj(r["device_keys"], u).items()) {
        if (dk.value("user_id", "") != u || dk.value("device_id", "") != id) continue;
        Device d;
        d.user_id = u;
        d.device_id = id;
        d.keys = dk;
        d.ed = jobj(dk, "keys").value("ed25519:" + id, "");
        d.curve = jobj(dk, "keys").value("curve25519:" + id, "");
        if (d.ed.empty() || d.curve.empty()) continue;
        if (!verify_obj(dk, u, "ed25519:" + id, d.ed)) {
          util::log("device %s/%s: bad self signature", u.c_str(), id.c_str());
          continue;
        }
        auto old = uk.devices.find(id);
        if (old != uk.devices.end()) {
          if (old->second.ed != d.ed) {
            util::log("device %s/%s changed its ed25519 key, ignoring", u.c_str(), id.c_str());
            c_.error("", "Warning: device " + id + " of " + u +
                             " changed its identity key! Ignoring the new key.");
            fresh[id] = old->second;
            continue;
          }
          d.local_verified = old->second.local_verified;
        }
        if (dk.contains("unsigned"))
          d.name = jobj(dk, "unsigned").value("device_display_name", "");
        fresh[id] = d;
      }
      // Update in place so Device pointers to unchanged devices stay valid.
      for (auto it = uk.devices.begin(); it != uk.devices.end();)
        it = fresh.count(it->first) ? std::next(it) : uk.devices.erase(it);
      for (auto &[id, d] : fresh) uk.devices[id] = std::move(d);
      auto pick = [&](const char *field) {
        return r.contains(field) && r[field].contains(u) ? r[field][u] : json();
      };
      json master = pick("master_keys");
      if (u == c_.user_id && !uk.master.is_null() && first_key_value(master) != uk.master_pub)
        me_changed = true;
      uk.master = master;
      uk.self_signing = pick("self_signing_keys");
      uk.user_signing = pick("user_signing_keys");
      uk.outdated = false;
      compute_flags(u, uk);
      save_user(u);
      if (u == c_.user_id) me_changed = true;
    }
  }
  if (me_changed)
    for (auto &[u, uk] : users_) compute_flags(u, uk);
  update_trust_cache();
}

Device *Crypto::find_device(const std::string &user, const std::string &device) {
  auto it = users_.find(user);
  if (it == users_.end()) return nullptr;
  auto d = it->second.devices.find(device);
  return d == it->second.devices.end() ? nullptr : &d->second;
}

Device *Crypto::device_by_curve(const std::string &user, const std::string &curve) {
  auto it = users_.find(user);
  if (it == users_.end()) return nullptr;
  for (auto &[id, d] : it->second.devices)
    if (d.curve == curve) return &d;
  return nullptr;
}

std::vector<Device> Crypto::devices_of(const std::string &user) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  std::vector<Device> out;
  auto it = users_.find(user);
  if (it != users_.end())
    for (auto &[id, d] : it->second.devices) out.push_back(d);
  return out;
}

bool Crypto::own_master_trusted() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  auto &me = users_[c_.user_id];
  return !trusted_master_.empty() && me.master_pub == trusted_master_;
}

bool Crypto::user_verified(const std::string &user) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (user == c_.user_id) return own_master_trusted();
  auto it = users_.find(user);
  if (it == users_.end() || it->second.master_pub.empty()) return false;
  auto &uk = it->second;
  if (!uk.local_master.empty() && uk.local_master == uk.master_pub) return true;
  return own_master_trusted() && users_[c_.user_id].usk_valid && uk.master_signed_by_me;
}

bool Crypto::device_verified(const std::string &user, const std::string &device) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (user == c_.user_id && device == c_.device_id) return true;
  Device *d = find_device(user, device);
  if (!d) return false;
  if (d->local_verified) return true;
  return d->cross_signed && user_verified(user);
}

void Crypto::update_trust_cache() {
  std::map<std::string, int> m;
  for (auto &[u, uk] : users_) {
    if (!user_verified(u)) {
      m[u] = 0;
      continue;
    }
    bool all = true;
    for (auto &[id, d] : uk.devices)
      if (!device_verified(u, id)) all = false;
    m[u] = all ? 1 : 2;
  }
  std::lock_guard<std::mutex> l(trust_mtx_);
  trust_cache_ = std::move(m);
  c_.dirty = true;
}

int Crypto::trust_cached(const std::string &user) {
  std::lock_guard<std::mutex> l(trust_mtx_);
  auto it = trust_cache_.find(user);
  return it == trust_cache_.end() ? 0 : it->second;
}

void Crypto::delete_device_trust_cache() {
  std::lock_guard<std::mutex> l(trust_mtx_);
  trust_cache_.clear();
}

// ---------------------------------------------------------------------------
// olm
// ---------------------------------------------------------------------------

void Crypto::ensure_olm_sessions(const std::vector<Device> &devs, bool force_new) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  json req = {{"one_time_keys", json::object()}, {"timeout", 10000}};
  int n = 0;
  for (auto &d : devs) {
    if (!force_new && !c_.store.olm_sessions(d.curve).empty()) continue;
    req["one_time_keys"][d.user_id][d.device_id] = "signed_curve25519";
    n++;
  }
  if (!n) return;
  json r = c_.api("POST", "/keys/claim", req, 60);
  for (auto &[user, devmap] : jobj(r, "one_time_keys").items()) {
    for (auto &[devid, keys] : devmap.items()) {
      Device *d = find_device(user, devid);
      if (!d) continue;
      for (auto &[kid, kobj] : keys.items()) {
        if (!kobj.is_object() || !verify_obj(kobj, user, "ed25519:" + devid, d->ed)) {
          util::log("bad OTK signature for %s/%s", user.c_str(), devid.c_str());
          continue;
        }
        std::string otk = kobj["key"];
        OSession s;
        std::string rnd = util::random_bytes(olm_create_outbound_session_random_length(s.get()));
        olm_check(olm_create_outbound_session(s.get(), account_->get(), d->curve.data(),
                                              d->curve.size(), otk.data(), otk.size(), &rnd[0],
                                              rnd.size()),
                  "create_outbound_session", s.error());
        c_.store.save_olm_session({d->curve, session_id_of(s), pickle(s, pickle_key_), now_ms()});
        break;
      }
    }
  }
}

json Crypto::olm_encrypt(const Device &d, const std::string &type, const json &content) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  auto rows = c_.store.olm_sessions(d.curve);
  if (rows.empty()) throw std::runtime_error("no olm session with " + d.device_id);
  OSession s;
  unpickle(s, pickle_key_, rows[0].pickle);
  json payload = {{"type", type},
                  {"content", content},
                  {"sender", c_.user_id},
                  {"sender_device", c_.device_id},
                  {"recipient", d.user_id},
                  {"recipient_keys", {{"ed25519", d.ed}}},
                  {"keys", {{"ed25519", ed_}}}};
  std::string pt = payload.dump();
  size_t mtype = olm_encrypt_message_type(s.get());
  std::string rnd = util::random_bytes(olm_encrypt_random_length(s.get()));
  std::string out(olm_encrypt_message_length(s.get(), pt.size()), '\0');
  olm_check(::olm_encrypt(s.get(), pt.data(), pt.size(), rnd.empty() ? nullptr : &rnd[0],
                        rnd.size(), &out[0], out.size()),
            "olm_encrypt", s.error());
  c_.store.save_olm_session({d.curve, rows[0].session_id, pickle(s, pickle_key_), now_ms()});
  json ct;
  ct[d.curve] = {{"type", (int)mtype}, {"body", out}};
  return {{"algorithm", OLM_ALGO}, {"sender_key", curve_}, {"ciphertext", ct}};
}

void Crypto::send_to_device(const std::string &type, const json &messages) {
  if (messages.empty()) return;
  c_.api("PUT", "/sendToDevice/" + util::url_encode(type) + "/" + util::random_id(16),
         {{"messages", messages}});
}

void Crypto::send_encrypted_to_devices(const std::vector<Device> &devs, const std::string &type,
                                       const json &content) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  ensure_olm_sessions(devs);
  json msgs = json::object();
  for (auto &d : devs) {
    try {
      msgs[d.user_id][d.device_id] = olm_encrypt(d, type, content);
    } catch (const std::exception &e) {
      util::log("olm encrypt to %s failed: %s", d.device_id.c_str(), e.what());
    }
  }
  send_to_device("m.room.encrypted", msgs);
}

json Crypto::olm_decrypt(const std::string &sender, const json &content, std::string &sender_key) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (content.value("algorithm", "") != OLM_ALGO) throw std::runtime_error("unknown algorithm");
  sender_key = content.value("sender_key", "");
  if (!content.contains("ciphertext") || !content["ciphertext"].contains(curve_))
    throw std::runtime_error("not encrypted for this device");
  const json &ct = content["ciphertext"][curve_];
  size_t type = ct.value("type", 1);
  std::string body = ct.value("body", "");
  std::string plaintext;
  bool ok = false, matched = false;
  for (auto &row : c_.store.olm_sessions(sender_key)) {
    OSession s;
    try {
      unpickle(s, pickle_key_, row.pickle);
    } catch (...) {
      continue;
    }
    if (type == 0) {
      std::string b = body;
      if (olm_matches_inbound_session_from(s.get(), sender_key.data(), sender_key.size(), &b[0],
                                           b.size()) != 1)
        continue;
      matched = true;
    }
    try {
      plaintext = olm_decrypt_msg(s, type, body);
    } catch (const OlmFailure &) {
      if (type == 0) break;  // matched but failed: likely a replay
      continue;
    }
    c_.store.save_olm_session({sender_key, row.session_id, pickle(s, pickle_key_), now_ms()});
    ok = true;
    break;
  }
  if (!ok) {
    if (matched) throw std::runtime_error("duplicate olm pre-key message (already decrypted)");
    if (type != 0) {
      maybe_unwedge(sender, sender_key);
      throw std::runtime_error("no matching olm session");
    }
    OSession s;
    std::string b = body;
    olm_check(olm_create_inbound_session_from(s.get(), account_->get(), sender_key.data(),
                                              sender_key.size(), &b[0], b.size()),
              "create_inbound_session", s.error());
    plaintext = olm_decrypt_msg(s, 0, body);
    olm_remove_one_time_keys(account_->get(), s.get());
    save_account();
    c_.store.save_olm_session({sender_key, session_id_of(s), pickle(s, pickle_key_), now_ms()});
  }
  json payload = json::parse(plaintext);
  if (payload.value("sender", "") != sender)
    throw std::runtime_error("olm payload sender mismatch");
  if (payload.value("recipient", "") != c_.user_id)
    throw std::runtime_error("olm payload recipient mismatch");
  if (!payload.contains("recipient_keys") ||
      jobj(payload, "recipient_keys").value("ed25519", "") != ed_)
    throw std::runtime_error("olm payload recipient key mismatch");
  Device *d = device_by_curve(sender, sender_key);
  if (d && payload.contains("keys") && jobj(payload, "keys").value("ed25519", "") != d->ed)
    throw std::runtime_error("olm payload ed25519 mismatch");
  return payload;
}

void Crypto::maybe_unwedge(const std::string &sender, const std::string &sender_key) {
  int64_t &last = unwedged_[sender_key];
  if (now_ms() - last < 3600 * 1000) return;
  last = now_ms();
  Device *d = device_by_curve(sender, sender_key);
  if (!d) {
    users_[sender].outdated = true;
    return;
  }
  Device copy = *d;
  try {
    ensure_olm_sessions({copy}, true);
    json msgs;
    msgs[copy.user_id][copy.device_id] = olm_encrypt(copy, "m.dummy", json::object());
    send_to_device("m.room.encrypted", msgs);
    util::log("unwedged olm session with %s/%s", sender.c_str(), copy.device_id.c_str());
  } catch (const std::exception &e) {
    util::log("unwedge failed: %s", e.what());
  }
}

// ---------------------------------------------------------------------------
// to-device
// ---------------------------------------------------------------------------

void Crypto::on_to_device(const json &events) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  for (auto &ev : events) {
    std::string type = ev.value("type", ""), sender = ev.value("sender", "");
    const json content = ev.value("content", json::object());
    try {
      if (type == "m.room.encrypted") {
        std::string sender_key;
        json payload = olm_decrypt(sender, content, sender_key);
        handle_decrypted(sender, payload, sender_key);
      } else if (type == "m.room_key_request") {
        handle_key_request(sender, content);
      } else if (util::starts_with(type, "m.key.verification.")) {
        verification_event(sender, type, content, "", "");
      } else if (type == "m.secret.request") {
        handle_secret_request(sender, content);
      }
    } catch (const std::exception &e) {
      util::log("to-device %s from %s: %s", type.c_str(), sender.c_str(), e.what());
    }
  }
}

void Crypto::handle_decrypted(const std::string &sender, const json &payload,
                              const std::string &sender_key) {
  std::string type = payload.value("type", "");
  json content = payload.value("content", json::object());
  util::log("decrypted to-device %s from %s", type.c_str(), sender.c_str());
  if (type == "m.room_key") handle_room_key(sender, payload, sender_key);
  else if (type == "m.forwarded_room_key") handle_forwarded_key(sender, content, sender_key);
  else if (type == "m.secret.send") handle_secret_send(sender, content, sender_key);
  else if (util::starts_with(type, "m.key.verification."))
    verification_event(sender, type, content, "", "");
}

bool Crypto::import_session(const std::string &room_id, const std::string &session_id,
                            const std::string &sender_key, const std::string &ed25519,
                            const std::string &session_key, const json &chain, bool exported,
                            bool backed_up) {
  auto s = std::make_unique<OInbound>();
  size_t rc = exported
                  ? olm_import_inbound_group_session(
                        s->get(), reinterpret_cast<const uint8_t *>(session_key.data()),
                        session_key.size())
                  : olm_init_inbound_group_session(
                        s->get(), reinterpret_cast<const uint8_t *>(session_key.data()),
                        session_key.size());
  olm_check(rc, "import_session", s->error());
  if (inbound_id_of(*s) != session_id) throw std::runtime_error("session id mismatch");
  InboundRow old;
  if (OInbound *existing = inbound_session(room_id, session_id, &old)) {
    if (olm_inbound_group_session_first_known_index(existing->get()) <=
        olm_inbound_group_session_first_known_index(s->get()))
      return false;  // we already have an equal or better copy
  }
  InboundRow row;
  row.room_id = room_id;
  row.session_id = session_id;
  row.sender_key = sender_key;
  row.ed25519 = ed25519;
  row.pickle = pickle(*s, pickle_key_);
  row.chain = chain.is_array() ? chain.dump() : "[]";
  row.backed_up = backed_up;
  row.imported = exported;
  c_.store.save_inbound(row);
  inbound_cache_[key_of(room_id, session_id)] = std::move(s);
  return true;
}

OInbound *Crypto::inbound_session(const std::string &room_id, const std::string &session_id,
                                  InboundRow *row_out) {
  std::string k = key_of(room_id, session_id);
  auto row = c_.store.inbound(room_id, session_id);
  if (!row) return nullptr;
  if (row_out) *row_out = *row;
  auto it = inbound_cache_.find(k);
  if (it != inbound_cache_.end()) return it->second.get();
  auto s = std::make_unique<OInbound>();
  try {
    unpickle(*s, pickle_key_, row->pickle);
  } catch (...) {
    return nullptr;
  }
  OInbound *p = s.get();
  inbound_cache_[k] = std::move(s);
  return p;
}

std::string Crypto::export_session(const std::string &room_id, const std::string &session_id,
                                   InboundRow *row_out) {
  OInbound *s = inbound_session(room_id, session_id, row_out);
  if (!s) return "";
  uint32_t idx = olm_inbound_group_session_first_known_index(s->get());
  std::string out(olm_export_inbound_group_session_length(s->get()), '\0');
  olm_check(olm_export_inbound_group_session(s->get(), reinterpret_cast<uint8_t *>(&out[0]),
                                             out.size(), idx),
            "export_session", s->error());
  return out;
}

void Crypto::handle_room_key(const std::string &sender, const json &payload,
                             const std::string &sender_key) {
  json content = payload.value("content", json::object());
  if (content.value("algorithm", "") != MEGOLM_ALGO) return;
  std::string room = content.value("room_id", ""), sid = content.value("session_id", "");
  std::string key = content.value("session_key", "");
  std::string ed = payload.contains("keys") ? jobj(payload, "keys").value("ed25519", "") : "";
  if (room.empty() || sid.empty() || key.empty()) return;
  if (import_session(room, sid, sender_key, ed, key, json::array(), false, false)) {
    util::log("received room key %s for %s from %s", sid.c_str(), room.c_str(), sender.c_str());
    cancel_key_request(sid);
    c_.session_arrived(room, sid);
  }
}

void Crypto::handle_forwarded_key(const std::string &sender, const json &content,
                                  const std::string &sender_key) {
  if (sender != c_.user_id) return;
  Device *d = device_by_curve(sender, sender_key);
  if (!d || !device_verified(sender, d->device_id)) {
    util::log("ignoring forwarded key from unverified device");
    return;
  }
  if (content.value("algorithm", "") != MEGOLM_ALGO) return;
  std::string room = content.value("room_id", ""), sid = content.value("session_id", "");
  json chain = jarr(content, "forwarding_curve25519_key_chain");
  chain.push_back(sender_key);
  if (import_session(room, sid, content.value("sender_key", ""),
                     content.value("sender_claimed_ed25519_key", ""),
                     content.value("session_key", ""), chain, true, false)) {
    util::log("received forwarded key %s", sid.c_str());
    cancel_key_request(sid);
    c_.session_arrived(room, sid);
  }
}

void Crypto::request_key(const std::string &room_id, const std::string &session_id,
                         const std::string &sender_key, bool to_device) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (inbound_session(room_id, session_id)) return;
  // First try the server side backup (only once per session).
  if (!backup_key_.empty() && !backup_tried_.count(session_id)) {
    backup_tried_.insert(session_id);
    try {
      backup_restore(room_id, session_id);
    } catch (const std::exception &e) {
      util::log("backup lookup failed: %s", e.what());
    }
    if (inbound_session(room_id, session_id)) return;
  }
  if (!to_device) return;
  auto it = key_requests_.find(session_id);
  if (it != key_requests_.end() && now_ms() - it->second.ts < 10 * 60 * 1000) return;
  KeyRequest kr{util::random_id(16), room_id, sender_key, now_ms()};
  json body = {{"algorithm", MEGOLM_ALGO}, {"room_id", room_id}, {"session_id", session_id}};
  if (!sender_key.empty()) body["sender_key"] = sender_key;
  json content = {{"action", "request"},
                  {"body", body},
                  {"request_id", kr.request_id},
                  {"requesting_device_id", c_.device_id}};
  json msgs;
  msgs[c_.user_id]["*"] = content;
  send_to_device("m.room_key_request", msgs);
  key_requests_[session_id] = kr;
}

void Crypto::cancel_key_request(const std::string &session_id) {
  auto it = key_requests_.find(session_id);
  if (it == key_requests_.end()) return;
  json msgs;
  msgs[c_.user_id]["*"] = {{"action", "request_cancellation"},
                           {"request_id", it->second.request_id},
                           {"requesting_device_id", c_.device_id}};
  key_requests_.erase(it);
  try {
    send_to_device("m.room_key_request", msgs);
  } catch (...) {
  }
}

void Crypto::handle_key_request(const std::string &sender, const json &content) {
  if (content.value("action", "") != "request") return;
  std::string dev = content.value("requesting_device_id", "");
  if (sender != c_.user_id || dev == c_.device_id) return;
  if (!device_verified(sender, dev)) {
    util::log("key request from unverified device %s ignored", dev.c_str());
    return;
  }
  json body = content.value("body", json::object());
  std::string room = body.value("room_id", ""), sid = body.value("session_id", "");
  InboundRow row;
  std::string key = export_session(room, sid, &row);
  if (key.empty()) return;
  json fwd = {{"algorithm", MEGOLM_ALGO},
              {"room_id", room},
              {"sender_key", row.sender_key},
              {"session_id", sid},
              {"session_key", key},
              {"sender_claimed_ed25519_key", row.ed25519},
              {"forwarding_curve25519_key_chain", json::parse(row.chain)}};
  Device *d = find_device(sender, dev);
  if (!d) return;
  send_encrypted_to_devices({*d}, "m.forwarded_room_key", fwd);
  util::log("forwarded key %s to %s", sid.c_str(), dev.c_str());
}

// ---------------------------------------------------------------------------
// megolm
// ---------------------------------------------------------------------------

void Crypto::rotate_room_session(const std::string &room_id) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  rotate_.insert(room_id);
}

json Crypto::encrypt_room(const std::string &room_id, const json &settings,
                          const std::vector<std::string> &users, const std::string &type,
                          const json &content) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  track_users(users);
  refresh_outdated();

  int64_t rot_ms = settings.value("rotation_period_ms", (int64_t)7 * 24 * 3600 * 1000);
  int rot_msgs = settings.value("rotation_period_msgs", 100);
  std::set<std::string> userset(users.begin(), users.end());

  OOutbound ob;
  auto row = c_.store.outbound(room_id);
  bool fresh = !row || rotate_.count(room_id) || row->msg_count >= rot_msgs ||
               now_ms() - row->created >= rot_ms;
  if (!fresh) {
    try {
      unpickle(ob, pickle_key_, row->pickle);
      // Somebody who had the key left: rotate.
      json shared_old = json::parse(row->shared);
      for (auto &[u, devs] : shared_old.items())
        if (!userset.count(u)) fresh = true;
    } catch (...) {
      fresh = true;
    }
  }
  if (fresh) {
    rotate_.erase(room_id);
    OOutbound nob;
    std::string rnd =
        util::random_bytes(olm_init_outbound_group_session_random_length(nob.get()));
    olm_check(olm_init_outbound_group_session(nob.get(), reinterpret_cast<uint8_t *>(&rnd[0]),
                                              rnd.size()),
              "init_outbound", nob.error());
    std::string sid = outbound_id_of(nob), key = outbound_key_of(nob);
    import_session(room_id, sid, curve_, ed_, key, json::array(), false, false);
    row = OutboundRow{room_id, pickle(nob, pickle_key_), "{}", now_ms(), 0};
    c_.store.save_outbound(*row);
    unpickle(ob, pickle_key_, row->pickle);
    util::log("new outbound session %s for %s", sid.c_str(), room_id.c_str());
  }
  std::string sid = outbound_id_of(ob);
  json shared = json::parse(row->shared);

  // Share the session with devices that don't have it yet.
  std::vector<Device> targets;
  for (auto &u : users) {
    auto it = users_.find(u);
    if (it == users_.end()) continue;
    for (auto &[id, d] : it->second.devices) {
      if (u == c_.user_id && id == c_.device_id) continue;
      bool has = false;
      if (shared.contains(u))
        for (auto &x : shared[u])
          if (x == id) has = true;
      if (!has) targets.push_back(d);
    }
  }
  if (!targets.empty()) {
    json key_content = {{"algorithm", MEGOLM_ALGO},
                        {"room_id", room_id},
                        {"session_id", sid},
                        {"session_key", outbound_key_of(ob)}};
    ensure_olm_sessions(targets);
    json msgs = json::object();
    int count = 0;
    std::vector<Device> sent;
    for (auto &d : targets) {
      try {
        msgs[d.user_id][d.device_id] = olm_encrypt(d, "m.room_key", key_content);
        count++;
      } catch (const std::exception &e) {
        util::log("cannot share key with %s/%s: %s", d.user_id.c_str(), d.device_id.c_str(),
                  e.what());
      }
      sent.push_back(d);  // also mark devices without OTKs so we don't retry forever
      if (count >= 200) {
        send_to_device("m.room.encrypted", msgs);
        msgs = json::object();
        count = 0;
      }
    }
    if (count) send_to_device("m.room.encrypted", msgs);
    for (auto &d : sent) shared[d.user_id].push_back(d.device_id);
    row->shared = shared.dump();
  }

  json plain = {{"type", type}, {"content", content}, {"room_id", room_id}};
  std::string pt = plain.dump();
  std::string out(olm_group_encrypt_message_length(ob.get(), pt.size()), '\0');
  olm_check(olm_group_encrypt(ob.get(), reinterpret_cast<const uint8_t *>(pt.data()), pt.size(),
                              reinterpret_cast<uint8_t *>(&out[0]), out.size()),
            "group_encrypt", ob.error());
  row->msg_count++;
  row->pickle = pickle(ob, pickle_key_);
  c_.store.save_outbound(*row);
  return {{"algorithm", MEGOLM_ALGO},
          {"sender_key", curve_},
          {"ciphertext", out},
          {"session_id", sid},
          {"device_id", c_.device_id}};
}

DecryptResult Crypto::decrypt_room(const std::string &room_id, const json &ev) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  DecryptResult r;
  const json content = ev.value("content", json::object());
  if (content.value("algorithm", "") != MEGOLM_ALGO) {
    r.error = "unsupported algorithm " + content.value("algorithm", "?");
    return r;
  }
  r.session_id = content.value("session_id", "");
  r.sender_key = content.value("sender_key", "");
  InboundRow row;
  OInbound *s = inbound_session(room_id, r.session_id, &row);
  if (!s) {
    r.missing_session = true;
    r.error = "waiting for the key (session " + r.session_id.substr(0, 10) + "…)";
    return r;
  }
  std::string ct = content.value("ciphertext", "");
  std::string b1 = ct;
  size_t max = olm_group_decrypt_max_plaintext_length(
      s->get(), reinterpret_cast<uint8_t *>(&b1[0]), b1.size());
  if (max == olm_error()) {
    r.error = std::string("decryption failed: ") + s->error();
    return r;
  }
  std::string b2 = ct, pt(max, '\0');
  uint32_t idx = 0;
  size_t n = olm_group_decrypt(s->get(), reinterpret_cast<uint8_t *>(&b2[0]), b2.size(),
                               reinterpret_cast<uint8_t *>(&pt[0]), pt.size(), &idx);
  if (n == olm_error()) {
    std::string err = s->error();
    if (err == "OLM_UNKNOWN_MESSAGE_INDEX") {
      r.missing_session = true;
      r.error = "the key we have starts after this message";
    } else {
      r.error = "decryption failed: " + err;
    }
    return r;
  }
  pt.resize(n);
  std::string rk = r.session_id + "|" + std::to_string(idx);
  std::string eid = ev.value("event_id", "");
  auto rp = replay_.find(rk);
  if (rp != replay_.end() && rp->second != eid) {
    r.error = "replayed message index (possible attack)";
    return r;
  }
  replay_[rk] = eid;
  json payload;
  try {
    payload = json::parse(pt);
  } catch (...) {
    r.error = "invalid decrypted payload";
    return r;
  }
  if (payload.value("room_id", "") != room_id) {
    r.error = "room id mismatch in encrypted payload";
    return r;
  }
  r.ok = true;
  r.event = ev;
  r.event["type"] = payload.value("type", "m.room.message");
  r.event["content"] = payload.value("content", json::object());
  if (content.contains("m.relates_to") && !r.event["content"].contains("m.relates_to"))
    r.event["content"]["m.relates_to"] = content["m.relates_to"];

  // Sender authenticity.
  std::string sender = ev.value("sender", "");
  Device *d = device_by_curve(sender, row.sender_key);
  if (!d) {
    if (users_.count(sender) == 0) track_users({sender});
    r.trust = row.imported ? "" : "unknown device";
  } else if (!row.ed25519.empty() && d->ed != row.ed25519) {
    r.trust = "DEVICE KEY MISMATCH";
  } else if (user_verified(sender) && !device_verified(sender, d->device_id)) {
    r.trust = "unverified device " + d->device_id;
  }
  return r;
}

// ---------------------------------------------------------------------------

void Crypto::after_sync(const json &r) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  int otk = -1;
  if (r.contains("device_one_time_keys_count"))
    otk = jobj(r, "device_one_time_keys_count").value("signed_curve25519", 0);
  bool fb_missing = false;
  if (r.contains("device_unused_fallback_key_types")) {
    fb_missing = true;
    for (auto &t : r["device_unused_fallback_key_types"])
      if (t == "signed_curve25519") fb_missing = false;
  }
  try {
    maintain_keys(otk, fb_missing);
  } catch (const std::exception &e) {
    util::log("key upload failed: %s", e.what());
  }
  try {
    refresh_outdated();
  } catch (const std::exception &e) {
    util::log("key query failed: %s", e.what());
  }
  if (now_ms() - last_backup_upload_ > 30000) {
    last_backup_upload_ = now_ms();
    try {
      backup_upload_pending();
    } catch (const std::exception &e) {
      util::log("backup upload failed: %s", e.what());
    }
  }
  // Expire stale verifications.
  for (auto it = verifs_.begin(); it != verifs_.end();) {
    if (now_ms() - it->second->updated > 10 * 60 * 1000) it = verifs_.erase(it);
    else ++it;
  }
}
