// End-to-end encryption: Olm/Megolm, device tracking, cross-signing,
// secret storage (SSSS), server-side key backup, key import/export and
// interactive SAS (emoji) verification.
#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "olm_wrap.h"
#include "store.h"
#include "util.h"

class Client;

extern const char *const OLM_ALGO;
extern const char *const MEGOLM_ALGO;
extern const char *const BACKUP_ALGO;

struct Device {
  std::string user_id, device_id, curve, ed, name;
  json keys;                    // signed device_keys object as published
  bool local_verified = false;  // verified interactively without cross-signing
  bool cross_signed = false;    // signed by the owner's (valid) self-signing key
};

struct UserKeys {
  std::map<std::string, Device> devices;
  json master, self_signing, user_signing;
  bool outdated = true;
  std::string local_master;     // master key verified interactively (no USK)
  // derived by compute_flags()
  std::string master_pub, ssk_pub, usk_pub;
  bool ssk_valid = false, usk_valid = false;
  bool master_signed_by_me = false;
};

struct Verification {
  enum State { REQUESTED, READY, STARTED, KEYS, SAS_SHOWN, CONFIRMED, DONE, CANCELLED };
  std::string txn, user, device;  // other side
  std::string room_id;            // set for in-room verification
  std::set<std::string> requested_devices;
  bool we_requested = false, we_started = false;
  State state = REQUESTED;
  std::unique_ptr<OSas> sas;
  json start_content;
  std::string commitment, their_key, our_key, mac_method;
  bool their_mac_ok = false, mac_sent = false, their_done = false, done_sent = false;
  json their_mac;
  int64_t updated = 0;
};

struct DecryptResult {
  bool ok = false;
  json event;              // decrypted event (type/content replaced)
  std::string error;       // human readable reason
  std::string session_id, sender_key;
  bool missing_session = false;
  std::string trust;       // warning about the sender device, empty if fine
};

class Crypto {
 public:
  explicit Crypto(Client &c);
  ~Crypto();

  void load_or_create();
  const std::string &curve_key() const { return curve_; }
  const std::string &ed_key() const { return ed_; }

  // ---- sync hooks (sync thread) -------------------------------------------
  void on_to_device(const json &events);
  void on_device_lists(const json &dl);
  void after_sync(const json &sync_response);
  void keys_changes_since(const std::string &from, const std::string &to);

  // ---- devices ------------------------------------------------------------
  void track_users(const std::vector<std::string> &users);
  void refresh_outdated();
  void force_refresh(const std::string &user);
  void rotate_room_session(const std::string &room_id);
  std::vector<Device> devices_of(const std::string &user);
  bool device_verified(const std::string &user, const std::string &device);
  bool user_verified(const std::string &user);
  bool own_master_trusted();
  // Cached for the UI thread (never blocks on network): 0 unknown/unverified,
  // 1 verified, 2 verified user with unverified devices.
  int trust_cached(const std::string &user);
  void delete_device_trust_cache();

  // ---- room messages ------------------------------------------------------
  json encrypt_room(const std::string &room_id, const json &settings,
                    const std::vector<std::string> &users, const std::string &type,
                    const json &content);
  DecryptResult decrypt_room(const std::string &room_id, const json &ev);
  // Look in the key backup and (if to_device) ask our other devices for a key.
  void request_key(const std::string &room_id, const std::string &session_id,
                   const std::string &sender_key, bool to_device = true);

  // ---- secrets / backup / cross-signing (secrets.cpp) ----------------------
  void recover(const std::string &key_or_passphrase);
  void bootstrap(const std::string &password, bool reset);
  void backup_restore(const std::string &room_id = "", const std::string &session_id = "");
  void backup_upload_pending();
  void backup_status();
  void export_keys(const std::string &path, const std::string &passphrase);
  void import_keys(const std::string &path, const std::string &passphrase);
  void request_secrets();
  void sign_own_device();
  void sign_user(const std::string &user);  // sign another user's master key with USK
  bool has_ssss() const;
  void status();

  // ---- verification (verification.cpp) ------------------------------------
  void verify_request(const std::string &user, const std::string &device,
                      const std::string &dm_room);
  void verification_event(const std::string &sender, const std::string &type,
                          const json &content, const std::string &room_id,
                          const std::string &event_id);
  void verify_accept(const std::string &txn);
  void verify_confirm(const std::string &txn, bool match);
  void verify_cancel(const std::string &txn, const std::string &code = "m.user",
                      const std::string &reason = "Cancelled by user");
  std::string latest_verification();

 private:
  friend class Client;
  // olm helpers
  void save_account();
  std::string sign(const std::string &msg);
  json device_keys();
  void maintain_keys(int otk_count, bool fallback_missing);
  bool verify_obj(const json &obj, const std::string &user, const std::string &key_id,
                  const std::string &pubkey);
  void compute_flags(const std::string &user, UserKeys &uk);
  void save_user(const std::string &user);
  void update_trust_cache();
  Device *find_device(const std::string &user, const std::string &device);
  Device *device_by_curve(const std::string &user, const std::string &curve);
  void ensure_olm_sessions(const std::vector<Device> &devs, bool force_new = false);
  json olm_encrypt(const Device &d, const std::string &type, const json &content);
  json olm_decrypt(const std::string &sender, const json &content, std::string &sender_key);
  void send_to_device(const std::string &type, const json &messages);
  // Encrypt `content` for each device and send it as to-device messages.
  void send_encrypted_to_devices(const std::vector<Device> &devs, const std::string &type,
                                 const json &content);
  void handle_decrypted(const std::string &sender, const json &payload,
                        const std::string &sender_key);
  void handle_room_key(const std::string &sender, const json &payload,
                       const std::string &sender_key);
  void handle_forwarded_key(const std::string &sender, const json &content,
                            const std::string &sender_key);
  void handle_key_request(const std::string &sender, const json &content);
  void maybe_unwedge(const std::string &sender, const std::string &sender_key);
  bool import_session(const std::string &room_id, const std::string &session_id,
                      const std::string &sender_key, const std::string &ed25519,
                      const std::string &session_key, const json &chain, bool exported,
                      bool backed_up);
  std::string export_session(const std::string &room_id, const std::string &session_id,
                             InboundRow *row_out = nullptr);
  OInbound *inbound_session(const std::string &room_id, const std::string &session_id,
                            InboundRow *row_out = nullptr);
  void cancel_key_request(const std::string &session_id);

  // secrets.cpp
  json fetch_backup_version();
  bool backup_trusted(const json &version);
  void store_secret(const std::string &name, const std::string &b64secret);
  std::string secret_b64(const std::string &name);
  void handle_secret_request(const std::string &sender, const json &content);
  void handle_secret_send(const std::string &sender, const json &content,
                          const std::string &sender_key);
  void after_secrets_changed();
  int import_backup_sessions(const json &rooms);

  // verification.cpp
  Verification *verif(const std::string &txn);
  void verif_send(Verification &v, const std::string &type, json content);
  void verif_start_sas(Verification &v);
  void verif_show_sas(Verification &v);
  void verif_send_mac(Verification &v);
  void verif_check_mac(Verification &v);
  void verif_finish(Verification &v);
  std::string verif_calc_mac(Verification &v, const std::string &input,
                             const std::string &info);

  Client &c_;
  std::recursive_mutex mtx_;
  std::unique_ptr<OAccount> account_;
  std::string pickle_key_, curve_, ed_;
  std::map<std::string, UserKeys> users_;
  std::map<std::string, std::unique_ptr<OInbound>> inbound_cache_;  // room|sid
  std::map<std::string, std::string> replay_;  // sid|index -> event id
  struct KeyRequest {
    std::string request_id, room_id, sender_key;
    int64_t ts = 0;
  };
  std::map<std::string, KeyRequest> key_requests_;  // by session id
  std::set<std::string> backup_tried_;
  std::map<std::string, int64_t> unwedged_;
  std::set<std::string> rotate_;  // rooms whose outbound session must rotate
  int64_t last_backup_upload_ = 0;

  // cross-signing private keys (raw seeds) and key backup
  std::string xs_master_, xs_self_, xs_user_, backup_key_;
  std::string trusted_master_;
  json backup_version_;  // cached /room_keys/version, null if none
  std::map<std::string, std::string> secret_requests_;  // request id -> name

  std::map<std::string, std::unique_ptr<Verification>> verifs_;
  std::string last_verif_;

  std::mutex trust_mtx_;
  std::map<std::string, int> trust_cache_;
};
