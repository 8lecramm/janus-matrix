// Secret storage (SSSS), cross-signing, server-side key backup,
// secret sharing between own devices and key export/import.
#include <fstream>
#include <sstream>
#include <sys/stat.h>

#include "client.h"
#include "crypto.h"

using util::b64_decode;
using util::b64_encode;

namespace {

const char *const SSSS_ALGO = "m.secret_storage.v1.aes-hmac-sha2";
const char *const SECRET_NAMES[] = {"m.cross_signing.master", "m.cross_signing.self_signing",
                                    "m.cross_signing.user_signing", "m.megolm_backup.v1"};

std::string random_iv() {
  std::string iv = util::random_bytes(16);
  iv[8] &= 0x7f;  // clear bit 63 to avoid counter overflow issues in some implementations
  return iv;
}

json ssss_encrypt(const std::string &key, const std::string &name, const std::string &plain,
                  const std::string &iv) {
  std::string k = util::hkdf_sha256(key, std::string(32, '\0'), name, 64);
  std::string ct = util::aes256_ctr(k.substr(0, 32), iv, plain);
  std::string mac = util::hmac_sha256(k.substr(32), ct);
  return {{"iv", b64_encode(iv, true)},
          {"ciphertext", b64_encode(ct, true)},
          {"mac", b64_encode(mac, true)}};
}

std::string ssss_decrypt(const std::string &key, const std::string &name, const json &enc) {
  std::string k = util::hkdf_sha256(key, std::string(32, '\0'), name, 64);
  std::string ct = b64_decode(enc.value("ciphertext", ""));
  std::string mac = b64_decode(enc.value("mac", ""));
  if (!util::const_eq(util::hmac_sha256(k.substr(32), ct), mac))
    throw std::runtime_error("bad MAC on secret " + name);
  return util::aes256_ctr(k.substr(0, 32), b64_decode(enc.value("iv", "")), ct);
}

bool ssss_check_key(const std::string &key, const json &desc) {
  if (!desc.contains("mac") || !desc.contains("iv")) return true;  // nothing to check against
  json e = ssss_encrypt(key, "", std::string(32, '\0'), b64_decode(desc["iv"]));
  return util::const_eq(b64_decode(e["mac"]), b64_decode(desc["mac"]));
}

// Recovery key: base58 of 0x8B 0x01 <32 byte key> <parity>
bool decode_recovery_key(const std::string &in, std::string &key) {
  std::string raw;
  try {
    raw = util::b58_decode(in);
  } catch (...) {
    return false;
  }
  if (raw.size() != 35 || (unsigned char)raw[0] != 0x8b || raw[1] != 0x01) return false;
  unsigned char parity = 0;
  for (unsigned char c : raw) parity ^= c;
  if (parity != 0) return false;
  key = raw.substr(2, 32);
  return true;
}

std::string encode_recovery_key(const std::string &key) {
  std::string raw = std::string("\x8b\x01", 2) + key;
  unsigned char parity = 0;
  for (unsigned char c : raw) parity ^= c;
  raw += (char)parity;
  std::string b58 = util::b58_encode(raw), out;
  for (size_t i = 0; i < b58.size(); i++) {
    if (i && i % 4 == 0) out += ' ';
    out += b58[i];
  }
  return out;
}

json make_cross_signing_key(const std::string &user, const std::string &usage,
                            const std::string &pub) {
  return {{"user_id", user}, {"usage", {usage}}, {"keys", {{"ed25519:" + pub, pub}}}};
}

std::string pk_decrypt(const std::string &priv, const json &sd) {
  OPkDecryption d;
  std::string pub(olm_pk_key_length(), '\0');
  olm_check(olm_pk_key_from_private(d.get(), &pub[0], pub.size(), priv.data(), priv.size()),
            "pk_key_from_private", d.error());
  std::string eph = sd.value("ephemeral", ""), mac = sd.value("mac", "");
  std::string ct = sd.value("ciphertext", "");
  std::string out(olm_pk_max_plaintext_length(d.get(), ct.size()), '\0');
  size_t n = olm_pk_decrypt(d.get(), eph.data(), eph.size(), mac.data(), mac.size(), &ct[0],
                            ct.size(), &out[0], out.size());
  olm_check(n, "pk_decrypt", d.error());
  out.resize(n);
  return out;
}

json pk_encrypt(const std::string &pub, const std::string &plain) {
  OPkEncryption e;
  olm_check(olm_pk_encryption_set_recipient_key(e.get(), pub.data(), pub.size()),
            "pk_set_recipient", e.error());
  std::string ct(olm_pk_ciphertext_length(e.get(), plain.size()), '\0');
  std::string mac(olm_pk_mac_length(e.get()), '\0');
  std::string eph(olm_pk_key_length(), '\0');
  std::string rnd = util::random_bytes(olm_pk_encrypt_random_length(e.get()));
  olm_check(olm_pk_encrypt(e.get(), plain.data(), plain.size(), &ct[0], ct.size(), &mac[0],
                           mac.size(), &eph[0], eph.size(), rnd.data(), rnd.size()),
            "pk_encrypt", e.error());
  return {{"ephemeral", eph}, {"ciphertext", ct}, {"mac", mac}};
}

}  // namespace

// ---------------------------------------------------------------------------

bool Crypto::has_ssss() const {
  std::lock_guard<std::mutex> l(c_.mtx);
  auto it = c_.account_data.find("m.secret_storage.default_key");
  return it != c_.account_data.end() && it->second.contains("key");
}

std::string Crypto::secret_b64(const std::string &name) {
  const std::string *raw = nullptr;
  if (name == "m.cross_signing.master") raw = &xs_master_;
  else if (name == "m.cross_signing.self_signing") raw = &xs_self_;
  else if (name == "m.cross_signing.user_signing") raw = &xs_user_;
  else if (name == "m.megolm_backup.v1") raw = &backup_key_;
  return raw && !raw->empty() ? b64_encode(*raw, true) : "";
}

void Crypto::store_secret(const std::string &name, const std::string &b64secret) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  std::string raw = b64_decode(util::trim(b64secret));
  if (raw.size() != 32) throw std::runtime_error("secret " + name + " has wrong length");
  auto &me = users_[c_.user_id];
  auto save = [&](const char *k, std::string &field) {
    field = raw;
    c_.store.set(k, b64_encode(raw, true));
  };
  if (name == "m.cross_signing.master") {
    if (pk_signing_pubkey(raw) != me.master_pub) throw std::runtime_error("master key mismatch");
    save("xs_master", xs_master_);
    trusted_master_ = me.master_pub;
    c_.store.set("trusted_master", trusted_master_);
  } else if (name == "m.cross_signing.self_signing") {
    if (pk_signing_pubkey(raw) != me.ssk_pub)
      throw std::runtime_error("self-signing key mismatch");
    save("xs_self", xs_self_);
  } else if (name == "m.cross_signing.user_signing") {
    if (pk_signing_pubkey(raw) != me.usk_pub)
      throw std::runtime_error("user-signing key mismatch");
    save("xs_user", xs_user_);
  } else if (name == "m.megolm_backup.v1") {
    json v = fetch_backup_version();
    if (v.is_null()) throw std::runtime_error("no key backup on the server");
    if (pk_pubkey_from_private(raw) != jobj(v, "auth_data").value("public_key", ""))
      throw std::runtime_error("backup key does not match the current backup");
    save("backup_key", backup_key_);
  }
}

json Crypto::fetch_backup_version() {
  try {
    backup_version_ = c_.api("GET", "/room_keys/version");
    if (backup_version_.value("algorithm", "") != BACKUP_ALGO) backup_version_ = nullptr;
  } catch (const MatrixError &e) {
    if (e.errcode == "M_NOT_FOUND") backup_version_ = nullptr;
    else throw;
  }
  return backup_version_;
}

bool Crypto::backup_trusted(const json &v) {
  if (v.is_null()) return false;
  std::string pub = jobj(v, "auth_data").value("public_key", "");
  if (!backup_key_.empty() && pk_pubkey_from_private(backup_key_) == pub) return true;
  // signed by our trusted master key or by this device?
  json ad = v["auth_data"];
  if (own_master_trusted() &&
      verify_obj(ad, c_.user_id, "ed25519:" + users_[c_.user_id].master_pub,
                 users_[c_.user_id].master_pub))
    return true;
  return verify_obj(ad, c_.user_id, "ed25519:" + c_.device_id, ed_);
}

void Crypto::recover(const std::string &input) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  std::string key_id;
  json desc;
  {
    std::lock_guard<std::mutex> ml(c_.mtx);
    auto it = c_.account_data.find("m.secret_storage.default_key");
    if (it == c_.account_data.end() || !it->second.contains("key")) {
      c_.error("", "No secret storage is set up for this account. Use /bootstrap to create it.");
      return;
    }
    key_id = it->second["key"];
    auto d = c_.account_data.find("m.secret_storage.key." + key_id);
    if (d != c_.account_data.end()) desc = d->second;
  }
  if (desc.is_null()) {
    // not in sync yet? fetch directly
    try {
      desc = c_.api("GET", "/user/" + util::url_encode(c_.user_id) + "/account_data/" +
                               util::url_encode("m.secret_storage.key." + key_id));
    } catch (...) {
      c_.error("", "Secret storage key description is missing.");
      return;
    }
  }
  if (desc.value("algorithm", "") != SSSS_ALGO) {
    c_.error("", "Unsupported secret storage algorithm.");
    return;
  }
  std::string key;
  if (!decode_recovery_key(input, key)) {
    if (!desc.contains("passphrase")) {
      c_.error("", "That is not a valid recovery key.");
      return;
    }
    json pp = desc["passphrase"];
    if (pp.value("algorithm", "") != "m.pbkdf2") {
      c_.error("", "Unsupported passphrase algorithm.");
      return;
    }
    c_.info("", "Deriving key from passphrase…");
    key = util::pbkdf2_sha512(input, pp.value("salt", ""), pp.value("iterations", 500000),
                              pp.value("bits", 256) / 8);
  }
  if (!ssss_check_key(key, desc)) {
    c_.error("", "Wrong recovery key or passphrase.");
    return;
  }
  force_refresh(c_.user_id);
  int found = 0;
  for (const char *name : SECRET_NAMES) {
    json enc;
    {
      std::lock_guard<std::mutex> ml(c_.mtx);
      auto it = c_.account_data.find(name);
      if (it == c_.account_data.end()) continue;
      if (!it->second.contains("encrypted") || !it->second["encrypted"].contains(key_id))
        continue;
      enc = it->second["encrypted"][key_id];
    }
    try {
      store_secret(name, ssss_decrypt(key, name, enc));
      found++;
    } catch (const std::exception &e) {
      c_.error("", std::string("Secret ") + name + ": " + e.what());
    }
  }
  c_.info("", "Recovered " + std::to_string(found) + " secret(s) from secret storage.");
  if (xs_self_.empty())
    c_.info("", "Secret storage holds no cross-signing keys, so this session can't verify "
                "itself from it. Verify with another device (/verify), or create new "
                "cross-signing keys with /bootstrap reset.");
  after_secrets_changed();
}

void Crypto::after_secrets_changed() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  for (auto &[u, uk] : users_) compute_flags(u, uk);
  if (!xs_self_.empty()) {
    try {
      sign_own_device();
    } catch (const std::exception &e) {
      c_.error("", std::string("Could not cross-sign this device: ") + e.what());
    }
  }
  update_trust_cache();
  if (!backup_key_.empty()) {
    try {
      backup_restore();
    } catch (const std::exception &e) {
      c_.error("", std::string("Key backup restore failed: ") + e.what());
    }
  }
}

void Crypto::sign_own_device() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (xs_self_.empty()) throw std::runtime_error("self-signing key not available");
  std::string ssk_pub = pk_signing_pubkey(xs_self_);
  auto &me = users_[c_.user_id];
  if (Device *d = find_device(c_.user_id, c_.device_id)) {
    if (d->cross_signed && ssk_pub == me.ssk_pub) return;  // already signed
  }
  json dk = device_keys();
  json unsig = dk;
  unsig.erase("signatures");
  dk["signatures"][c_.user_id]["ed25519:" + ssk_pub] = pk_sign(xs_self_, util::canonical(unsig));
  json body;
  body[c_.user_id][c_.device_id] = dk;
  json r = c_.api("POST", "/keys/signatures/upload", body);
  if (r.contains("failures") && !r["failures"].empty())
    throw std::runtime_error(r["failures"].dump());
  c_.info("", "This device is now cross-signed (verified).");
  force_refresh(c_.user_id);
}

void Crypto::sign_user(const std::string &user) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (xs_user_.empty()) throw std::runtime_error("user-signing key not available");
  auto it = users_.find(user);
  if (it == users_.end() || it->second.master.is_null())
    throw std::runtime_error(user + " has no cross-signing keys");
  json mk = it->second.master;
  json unsig = mk;
  unsig.erase("signatures");
  unsig.erase("unsigned");
  std::string usk_pub = pk_signing_pubkey(xs_user_);
  json signed_mk = unsig;
  signed_mk["signatures"][c_.user_id]["ed25519:" + usk_pub] =
      pk_sign(xs_user_, util::canonical(unsig));
  json body;
  body[user][it->second.master_pub] = signed_mk;
  json r = c_.api("POST", "/keys/signatures/upload", body);
  if (r.contains("failures") && !r["failures"].empty())
    throw std::runtime_error(r["failures"].dump());
  force_refresh(user);
}

// ---------------------------------------------------------------------------
// key backup
// ---------------------------------------------------------------------------

int Crypto::import_backup_sessions(const json &rooms) {
  int n = 0;
  std::vector<std::pair<std::string, std::string>> arrived;
  c_.store.transaction([&] {
    for (auto &[room_id, rj] : rooms.items()) {
      for (auto &[sid, sj] : jobj(rj, "sessions").items()) {
        try {
          json data = json::parse(pk_decrypt(backup_key_, sj["session_data"]));
          if (data.value("algorithm", "") != MEGOLM_ALGO) continue;
          std::string ed;
          if (data.contains("sender_claimed_keys"))
            ed = jobj(data, "sender_claimed_keys").value("ed25519", "");
          if (import_session(room_id, sid, data.value("sender_key", ""), ed,
                             data.value("session_key", ""),
                             jarr(data, "forwarding_curve25519_key_chain"), true,
                             true)) {
            n++;
            arrived.push_back({room_id, sid});
          }
        } catch (const std::exception &e) {
          util::log("backup session %s: %s", sid.c_str(), e.what());
        }
      }
    }
  });
  for (auto &[r, s] : arrived) c_.session_arrived(r, s);
  return n;
}

void Crypto::backup_restore(const std::string &room_id, const std::string &session_id) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (backup_key_.empty()) {
    if (room_id.empty())
      c_.error("", "No backup key. Use /recovery first (or verify with another device).");
    return;
  }
  json v = backup_version_.is_null() ? fetch_backup_version() : backup_version_;
  if (v.is_null()) {
    if (room_id.empty()) c_.error("", "There is no key backup on the server.");
    return;
  }
  if (pk_pubkey_from_private(backup_key_) != jobj(v, "auth_data").value("public_key", "")) {
    c_.error("", "Our backup key does not match the server's current backup.");
    return;
  }
  std::string ver = util::url_encode(v.value("version", ""));
  if (!session_id.empty()) {
    try {
      json sj = c_.api("GET", "/room_keys/keys/" + util::url_encode(room_id) + "/" +
                                  util::url_encode(session_id) + "?version=" + ver);
      json rooms;
      rooms[room_id]["sessions"][session_id] = sj;
      import_backup_sessions(rooms);
    } catch (const MatrixError &e) {
      if (e.errcode != "M_NOT_FOUND") throw;
    }
    return;
  }
  c_.info("", "Downloading keys from the server-side backup (version " + v.value("version", "") +
                  ")…");
  json all = c_.api("GET", "/room_keys/keys?version=" + ver, nullptr, 300);
  int n = import_backup_sessions(all.value("rooms", json::object()));
  c_.info("", "Restored " + std::to_string(n) + " new room key(s) from the backup.");
}

void Crypto::backup_upload_pending() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  if (backup_version_.is_null()) {
    static int64_t last_check = 0;
    if (util::now_ms() - last_check < 10 * 60 * 1000) return;
    last_check = util::now_ms();
    fetch_backup_version();
  }
  if (!backup_trusted(backup_version_)) return;
  std::string pub = jobj(backup_version_, "auth_data").value("public_key", "");
  std::string ver = backup_version_.value("version", "");
  for (int round = 0; round < 20; round++) {
    auto rows = c_.store.inbound_not_backed_up(100);
    if (rows.empty()) return;
    json rooms = json::object();
    for (auto &row : rows) {
      InboundRow r2;
      std::string key = export_session(row.room_id, row.session_id, &r2);
      if (key.empty()) continue;
      OInbound *s = inbound_session(row.room_id, row.session_id);
      json chain = json::parse(row.chain);
      json data = {{"algorithm", MEGOLM_ALGO},
                   {"sender_key", row.sender_key},
                   {"session_key", key},
                   {"sender_claimed_keys", {{"ed25519", row.ed25519}}},
                   {"forwarding_curve25519_key_chain", chain}};
      rooms[row.room_id]["sessions"][row.session_id] = {
          {"first_message_index", olm_inbound_group_session_first_known_index(s->get())},
          {"forwarded_count", chain.size()},
          {"is_verified", false},
          {"session_data", pk_encrypt(pub, data.dump())}};
    }
    try {
      c_.api("PUT", "/room_keys/keys?version=" + util::url_encode(ver), {{"rooms", rooms}}, 120);
    } catch (const MatrixError &e) {
      if (e.errcode == "M_WRONG_ROOM_KEYS_VERSION" || e.errcode == "M_NOT_FOUND") {
        backup_version_ = nullptr;
        c_.error("", "The key backup was replaced on the server; uploads paused. "
                     "Use /recovery to unlock the new one.");
        return;
      }
      throw;
    }
    for (auto &row : rows) c_.store.mark_backed_up(row.room_id, row.session_id);
    util::log("backed up %zu sessions", rows.size());
  }
}

void Crypto::backup_status() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  json v = fetch_backup_version();
  if (v.is_null()) {
    c_.info("", "Key backup: none on the server. /bootstrap creates one.");
    return;
  }
  std::string s = "Key backup: version " + v.value("version", "?") + ", " +
                  std::to_string(v.value("count", 0)) + " keys on server. ";
  s += backup_key_.empty() ? "Locked (use /recovery)." : "Unlocked.";
  s += backup_trusted(v) ? " Uploading new keys." : " Not trusted for upload.";
  c_.info("", s);
}

// ---------------------------------------------------------------------------
// bootstrap: create cross-signing keys, secret storage and key backup
// ---------------------------------------------------------------------------

void Crypto::bootstrap(const std::string &password, bool reset) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  force_refresh(c_.user_id);
  auto &me = users_[c_.user_id];
  bool have_xs = !xs_master_.empty() && !xs_self_.empty() && !xs_user_.empty() &&
                 pk_signing_pubkey(xs_master_) == me.master_pub;
  if (!me.master.is_null() && !have_xs && !reset) {
    c_.error("", "Cross-signing is already set up for this account. Unlock it with "
                 "/recovery <key>, or verify with another device (/verify). "
                 "To throw away the old identity use /bootstrap reset.");
    return;
  }
  if (!have_xs) {
    c_.info("", "Creating cross-signing keys…");
    std::string mseed = util::random_bytes(32), sseed = util::random_bytes(32),
                useed = util::random_bytes(32);
    std::string mpub = pk_signing_pubkey(mseed);
    json master = make_cross_signing_key(c_.user_id, "master", mpub);
    master["signatures"][c_.user_id]["ed25519:" + c_.device_id] = sign(util::canonical(master));
    json ssk = make_cross_signing_key(c_.user_id, "self_signing", pk_signing_pubkey(sseed));
    ssk["signatures"][c_.user_id]["ed25519:" + mpub] = pk_sign(mseed, util::canonical(ssk));
    json usk = make_cross_signing_key(c_.user_id, "user_signing", pk_signing_pubkey(useed));
    usk["signatures"][c_.user_id]["ed25519:" + mpub] = pk_sign(mseed, util::canonical(usk));
    json m_unsigned = make_cross_signing_key(c_.user_id, "master", mpub);
    (void)m_unsigned;
    c_.api_uia("POST", "/keys/device_signing/upload",
               {{"master_key", master}, {"self_signing_key", ssk}, {"user_signing_key", usk}},
               password);
    xs_master_ = mseed;
    xs_self_ = sseed;
    xs_user_ = useed;
    c_.store.set("xs_master", b64_encode(mseed, true));
    c_.store.set("xs_self", b64_encode(sseed, true));
    c_.store.set("xs_user", b64_encode(useed, true));
    trusted_master_ = mpub;
    c_.store.set("trusted_master", mpub);
    force_refresh(c_.user_id);
    sign_own_device();
  }

  // Key backup: reuse the existing one if we can read it, else create a new one.
  json v = fetch_backup_version();
  if (v.is_null() || backup_key_.empty() ||
      pk_pubkey_from_private(backup_key_) != jobj(v, "auth_data").value("public_key", "")) {
    c_.info("", "Creating a new server-side key backup…");
    std::string priv = util::random_bytes(32);
    std::string pub = pk_pubkey_from_private(priv);
    json auth = {{"public_key", pub}};
    std::string can = util::canonical(auth);
    auth["signatures"][c_.user_id]["ed25519:" + c_.device_id] = sign(can);
    auth["signatures"][c_.user_id]["ed25519:" + pk_signing_pubkey(xs_master_)] =
        pk_sign(xs_master_, can);
    c_.api("POST", "/room_keys/version", {{"algorithm", BACKUP_ALGO}, {"auth_data", auth}});
    backup_key_ = priv;
    c_.store.set("backup_key", b64_encode(priv, true));
    c_.store.reset_backed_up();
    fetch_backup_version();
  }

  // New secret storage key, holding all four secrets.
  std::string skey = util::random_bytes(32);
  std::string key_id = util::random_id(32);
  json enc0 = ssss_encrypt(skey, "", std::string(32, '\0'), random_iv());
  json desc = {{"algorithm", SSSS_ALGO}, {"name", "janus recovery key"},
               {"iv", enc0["iv"]}, {"mac", enc0["mac"]}};
  auto put_ad = [&](const std::string &type, const json &content) {
    c_.api("PUT", "/user/" + util::url_encode(c_.user_id) + "/account_data/" +
                      util::url_encode(type),
           content);
    std::lock_guard<std::mutex> ml(c_.mtx);
    c_.account_data[type] = content;
  };
  put_ad("m.secret_storage.key." + key_id, desc);
  for (const char *name : SECRET_NAMES) {
    std::string s = secret_b64(name);
    if (s.empty()) continue;
    put_ad(name, {{"encrypted", {{key_id, ssss_encrypt(skey, name, s, random_iv())}}}});
  }
  put_ad("m.secret_storage.default_key", {{"key", key_id}});
  for (auto &[u, uk] : users_) compute_flags(u, uk);
  update_trust_cache();

  std::string rk = encode_recovery_key(skey);
  UiRequest r;
  r.type = UiRequest::DIALOG;
  r.id = "recovery-key";
  r.title = "Your new recovery key";
  r.lines = {"Encryption is set up: cross-signing, secret storage and key backup.",
             "",
             "Write this recovery key down and keep it somewhere safe.",
             "You need it to read your encrypted history on new devices:",
             "",
             "    " + rk,
             "",
             "It is shown only once and is not stored by janus."};
  r.options = {{'\n', "I saved it"}};
  r.on_choice = [](int) {};
  c_.ui_request(std::move(r));
  try {
    backup_upload_pending();
  } catch (const std::exception &e) {
    c_.error("", std::string("Backup upload: ") + e.what());
  }
}

// ---------------------------------------------------------------------------
// secret sharing between our own devices
// ---------------------------------------------------------------------------

void Crypto::request_secrets() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  json msgs;
  for (const char *name : SECRET_NAMES) {
    if (!secret_b64(name).empty()) continue;
    std::string rid = util::random_id(16);
    secret_requests_[rid] = name;
    msgs[c_.user_id]["*"] = {{"name", name},
                             {"action", "request"},
                             {"requesting_device_id", c_.device_id},
                             {"request_id", rid}};
    send_to_device("m.secret.request", msgs);
  }
}

void Crypto::handle_secret_request(const std::string &sender, const json &content) {
  if (content.value("action", "") != "request") return;
  std::string dev = content.value("requesting_device_id", "");
  if (sender != c_.user_id || dev == c_.device_id) return;
  if (!device_verified(sender, dev)) {
    util::log("secret request from unverified device %s ignored", dev.c_str());
    return;
  }
  std::string secret = secret_b64(content.value("name", ""));
  if (secret.empty()) return;
  Device *d = find_device(sender, dev);
  if (!d) return;
  send_encrypted_to_devices({*d}, "m.secret.send",
                            {{"request_id", content.value("request_id", "")}, {"secret", secret}});
  c_.info("", "Shared secret " + content.value("name", "") + " with your device " + dev);
}

void Crypto::handle_secret_send(const std::string &sender, const json &content,
                                const std::string &sender_key) {
  if (sender != c_.user_id) return;
  Device *d = device_by_curve(sender, sender_key);
  if (!d || !device_verified(sender, d->device_id)) {
    util::log("secret from unverified device ignored");
    return;
  }
  const std::string from_device = d->device_id;  // d is invalidated by force_refresh()
  auto it = secret_requests_.find(content.value("request_id", ""));
  if (it == secret_requests_.end()) return;
  std::string name = it->second;
  secret_requests_.erase(it);
  json msgs;
  msgs[c_.user_id]["*"] = {{"action", "request_cancellation"},
                           {"requesting_device_id", c_.device_id},
                           {"request_id", content.value("request_id", "")}};
  try {
    send_to_device("m.secret.request", msgs);
  } catch (...) {
  }
  try {
    force_refresh(c_.user_id);
    store_secret(name, content.value("secret", ""));
    c_.info("", "Received " + name + " from device " + from_device);
    after_secrets_changed();
  } catch (const std::exception &e) {
    c_.error("", "Received secret " + name + " is invalid: " + e.what());
  }
}

// ---------------------------------------------------------------------------
// key export / import (Element compatible "MEGOLM SESSION DATA")
// ---------------------------------------------------------------------------

static const char *EXPORT_HEADER = "-----BEGIN MEGOLM SESSION DATA-----";
static const char *EXPORT_FOOTER = "-----END MEGOLM SESSION DATA-----";

void Crypto::export_keys(const std::string &path, const std::string &passphrase) {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  json arr = json::array();
  for (auto &row : c_.store.all_inbound()) {
    std::string key = export_session(row.room_id, row.session_id);
    if (key.empty()) continue;
    arr.push_back({{"algorithm", MEGOLM_ALGO},
                   {"room_id", row.room_id},
                   {"sender_key", row.sender_key},
                   {"session_id", row.session_id},
                   {"session_key", key},
                   {"sender_claimed_keys", {{"ed25519", row.ed25519}}},
                   {"forwarding_curve25519_key_chain", json::parse(row.chain)}});
  }
  const int rounds = 500000;
  std::string salt = util::random_bytes(16), iv = random_iv();
  std::string keys = util::pbkdf2_sha512(passphrase, salt, rounds, 64);
  std::string ct = util::aes256_ctr(keys.substr(0, 32), iv, arr.dump());
  std::string data = std::string(1, '\x01') + salt + iv;
  data += (char)((rounds >> 24) & 0xff);
  data += (char)((rounds >> 16) & 0xff);
  data += (char)((rounds >> 8) & 0xff);
  data += (char)(rounds & 0xff);
  data += ct;
  data += util::hmac_sha256(keys.substr(32), data);
  std::string b64 = b64_encode(data, true);
  std::ofstream f(path, std::ios::trunc);
  if (!f) throw std::runtime_error("cannot write " + path);
  chmod(path.c_str(), 0600);
  f << EXPORT_HEADER << "\n";
  for (size_t i = 0; i < b64.size(); i += 96) f << b64.substr(i, 96) << "\n";
  f << EXPORT_FOOTER << "\n";
  c_.info("", "Exported " + std::to_string(arr.size()) + " room keys to " + path);
}

void Crypto::import_keys(const std::string &path, const std::string &passphrase) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("cannot read " + path);
  std::string line, b64;
  bool in = false;
  while (std::getline(f, line)) {
    line = util::trim(line);
    if (line == EXPORT_HEADER) in = true;
    else if (line == EXPORT_FOOTER) break;
    else if (in) b64 += line;
  }
  std::string data = b64_decode(b64);
  if (data.size() < 1 + 16 + 16 + 4 + 32 || data[0] != 1)
    throw std::runtime_error("not a valid key export file");
  std::string salt = data.substr(1, 16), iv = data.substr(17, 16);
  int rounds = ((unsigned char)data[33] << 24) | ((unsigned char)data[34] << 16) |
               ((unsigned char)data[35] << 8) | (unsigned char)data[36];
  std::string ct = data.substr(37, data.size() - 37 - 32);
  std::string mac = data.substr(data.size() - 32);
  c_.info("", "Decrypting key file…");
  std::string keys = util::pbkdf2_sha512(passphrase, salt, rounds, 64);
  if (!util::const_eq(util::hmac_sha256(keys.substr(32), data.substr(0, data.size() - 32)), mac))
    throw std::runtime_error("wrong passphrase (MAC mismatch)");
  json arr = json::parse(util::aes256_ctr(keys.substr(0, 32), iv, ct));
  std::lock_guard<std::recursive_mutex> l(mtx_);
  int n = 0;
  std::vector<std::pair<std::string, std::string>> arrived;
  c_.store.transaction([&] {
    for (auto &k : arr) {
      try {
        if (k.value("algorithm", "") != MEGOLM_ALGO) continue;
        std::string ed;
        if (k.contains("sender_claimed_keys")) ed = jobj(k, "sender_claimed_keys").value("ed25519", "");
        if (import_session(k.value("room_id", ""), k.value("session_id", ""),
                           k.value("sender_key", ""), ed, k.value("session_key", ""),
                           jarr(k, "forwarding_curve25519_key_chain"), true,
                           false)) {
          n++;
          arrived.push_back({k.value("room_id", ""), k.value("session_id", "")});
        }
      } catch (const std::exception &e) {
        util::log("import: %s", e.what());
      }
    }
  });
  for (auto &[r, s] : arrived) c_.session_arrived(r, s);
  c_.info("", "Imported " + std::to_string(n) + " new keys (" + std::to_string(arr.size()) +
                  " in file).");
}

// ---------------------------------------------------------------------------

void Crypto::status() {
  std::lock_guard<std::recursive_mutex> l(mtx_);
  auto &me = users_[c_.user_id];
  auto yn = [](bool b) { return std::string(b ? "yes" : "no"); };
  c_.info("", "── Encryption status ──");
  c_.info("", "Device: " + c_.device_id + "  ed25519: " + ed_);
  c_.info("", "        curve25519: " + curve_);
  c_.info("", "Cross-signing on account: " + yn(!me.master.is_null()) +
                  ", identity trusted here: " + yn(own_master_trusted()) +
                  ", this device cross-signed: " +
                  yn(find_device(c_.user_id, c_.device_id) &&
                     find_device(c_.user_id, c_.device_id)->cross_signed));
  c_.info("", "Private keys here: master " + yn(!xs_master_.empty()) + ", self-signing " +
                  yn(!xs_self_.empty()) + ", user-signing " + yn(!xs_user_.empty()) +
                  ", backup " + yn(!backup_key_.empty()));
  c_.info("", "Secret storage on account: " + yn(has_ssss()) +
                  "   Room keys stored: " + std::to_string(c_.store.inbound_count()));
  try {
    backup_status();
  } catch (const std::exception &e) {
    c_.error("", std::string("backup: ") + e.what());
  }
  if (!own_master_trusted())
    c_.info("", "Tip: /recovery <recovery key or passphrase>, or /verify to verify with "
                "another of your devices. New account? /bootstrap sets everything up.");
}
