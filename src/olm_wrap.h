// RAII wrappers around libolm objects plus pickling helpers.
#pragma once

#include <olm/olm.h>
#include <olm/pk.h>
#include <olm/sas.h>

#include <stdexcept>
#include <string>
#include <vector>

#define MX_OLM_WRAPPER(Name, Type, size_fn, init_fn, clear_fn, err_fn)  \
  class Name {                                                         \
   public:                                                             \
    Name() : buf_(size_fn()), p_(init_fn(buf_.data())) {}              \
    ~Name() { clear_fn(p_); }                                          \
    Name(const Name &) = delete;                                       \
    Name &operator=(const Name &) = delete;                            \
    Type *get() const { return p_; }                                   \
    std::string error() const { return err_fn(p_); }                   \
                                                                       \
   private:                                                            \
    std::vector<uint8_t> buf_;                                         \
    Type *p_;                                                          \
  };

MX_OLM_WRAPPER(OAccount, OlmAccount, olm_account_size, olm_account, olm_clear_account,
               olm_account_last_error)
MX_OLM_WRAPPER(OSession, OlmSession, olm_session_size, olm_session, olm_clear_session,
               olm_session_last_error)
MX_OLM_WRAPPER(OInbound, OlmInboundGroupSession, olm_inbound_group_session_size,
               olm_inbound_group_session, olm_clear_inbound_group_session,
               olm_inbound_group_session_last_error)
MX_OLM_WRAPPER(OOutbound, OlmOutboundGroupSession, olm_outbound_group_session_size,
               olm_outbound_group_session, olm_clear_outbound_group_session,
               olm_outbound_group_session_last_error)
MX_OLM_WRAPPER(OUtility, OlmUtility, olm_utility_size, olm_utility, olm_clear_utility,
               olm_utility_last_error)
MX_OLM_WRAPPER(OPkDecryption, OlmPkDecryption, olm_pk_decryption_size, olm_pk_decryption,
               olm_clear_pk_decryption, olm_pk_decryption_last_error)
MX_OLM_WRAPPER(OPkEncryption, OlmPkEncryption, olm_pk_encryption_size, olm_pk_encryption,
               olm_clear_pk_encryption, olm_pk_encryption_last_error)
MX_OLM_WRAPPER(OPkSigning, OlmPkSigning, olm_pk_signing_size, olm_pk_signing,
               olm_clear_pk_signing, olm_pk_signing_last_error)
MX_OLM_WRAPPER(OSas, OlmSAS, olm_sas_size, olm_sas, olm_clear_sas, olm_sas_last_error)

#undef MX_OLM_WRAPPER

struct OlmFailure : std::runtime_error {
  using std::runtime_error::runtime_error;
};

inline void olm_check(size_t rc, const std::string &what, const std::string &err) {
  if (rc == olm_error()) throw OlmFailure(what + ": " + err);
}

// Generic pickle/unpickle helpers. The libolm unpickle functions destroy their
// input buffer, so we always operate on copies.
#define MX_PICKLE_FUNCS(W, len_fn, pickle_fn, unpickle_fn)                           \
  inline std::string pickle(const W &o, const std::string &key) {                    \
    std::string out(len_fn(o.get()), '\0');                                          \
    olm_check(pickle_fn(o.get(), key.data(), key.size(), &out[0], out.size()),       \
              "pickle", o.error());                                                  \
    return out;                                                                      \
  }                                                                                  \
  inline void unpickle(W &o, const std::string &key, std::string data) {             \
    olm_check(unpickle_fn(o.get(), key.data(), key.size(), &data[0], data.size()),   \
              "unpickle", o.error());                                                \
  }

MX_PICKLE_FUNCS(OAccount, olm_pickle_account_length, olm_pickle_account, olm_unpickle_account)
MX_PICKLE_FUNCS(OSession, olm_pickle_session_length, olm_pickle_session, olm_unpickle_session)
MX_PICKLE_FUNCS(OInbound, olm_pickle_inbound_group_session_length,
                olm_pickle_inbound_group_session, olm_unpickle_inbound_group_session)
MX_PICKLE_FUNCS(OOutbound, olm_pickle_outbound_group_session_length,
                olm_pickle_outbound_group_session, olm_unpickle_outbound_group_session)

#undef MX_PICKLE_FUNCS

// ed25519 signature check
inline bool ed25519_verify(const std::string &pubkey, const std::string &message,
                           std::string signature) {
  OUtility u;
  return olm_ed25519_verify(u.get(), pubkey.data(), pubkey.size(), message.data(),
                            message.size(), &signature[0], signature.size()) == 0;
}

// Derive ed25519 public key from a 32 byte seed (cross-signing keys).
inline std::string pk_signing_pubkey(const std::string &seed) {
  OPkSigning s;
  std::string pub(olm_pk_signing_public_key_length(), '\0');
  olm_check(olm_pk_signing_key_from_seed(s.get(), &pub[0], pub.size(), seed.data(),
                                         seed.size()),
            "pk_signing", s.error());
  return pub;
}

inline std::string pk_sign(const std::string &seed, const std::string &message) {
  OPkSigning s;
  std::string pub(olm_pk_signing_public_key_length(), '\0');
  olm_check(olm_pk_signing_key_from_seed(s.get(), &pub[0], pub.size(), seed.data(),
                                         seed.size()),
            "pk_signing", s.error());
  std::string sig(olm_pk_signature_length(), '\0');
  olm_check(olm_pk_sign(s.get(), reinterpret_cast<const uint8_t *>(message.data()),
                        message.size(), reinterpret_cast<uint8_t *>(&sig[0]), sig.size()),
            "pk_sign", s.error());
  return sig;
}

// curve25519 public key from private key (key backup).
inline std::string pk_pubkey_from_private(const std::string &priv) {
  OPkDecryption d;
  std::string pub(olm_pk_key_length(), '\0');
  olm_check(olm_pk_key_from_private(d.get(), &pub[0], pub.size(), priv.data(), priv.size()),
            "pk_key_from_private", d.error());
  return pub;
}
