#include "http.h"

#include <curl/curl.h>

std::atomic<bool> Http::abort_all{false};

void http_global_init() { curl_global_init(CURL_GLOBAL_DEFAULT); }

Http::Http() : curl_(curl_easy_init()) {}
Http::~Http() { curl_easy_cleanup(static_cast<CURL *>(curl_)); }

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
  static_cast<std::string *>(ud)->append(ptr, size * nmemb);
  return size * nmemb;
}

static int progress_cb(void *, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
  return Http::abort_all.load() ? 1 : 0;
}

HttpResponse Http::request(const std::string &method, const std::string &url,
                           const std::string &body,
                           const std::vector<std::string> &headers, long timeout_s) {
  HttpResponse r;
  CURL *c = static_cast<CURL *>(curl_);
  if (!c) {
    r.error = "curl init failed";
    return r;
  }
  curl_easy_reset(c);
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, method.c_str());
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 5L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT, timeout_s);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_USERAGENT, "janus/" JANUS_VERSION);
  curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "");  // enable gzip etc.
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &r.body);
  curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
  curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress_cb);
  if (method != "GET" && method != "DELETE") {
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)body.size());
  } else if (method == "DELETE" && !body.empty()) {
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)body.size());
  }
  struct curl_slist *hl = nullptr;
  for (const auto &h : headers) hl = curl_slist_append(hl, h.c_str());
  curl_easy_setopt(c, CURLOPT_HTTPHEADER, hl);

  CURLcode rc = curl_easy_perform(c);
  curl_slist_free_all(hl);
  if (rc != CURLE_OK) {
    r.error = curl_easy_strerror(rc);
    r.status = 0;
    return r;
  }
  curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.status);
  return r;
}
