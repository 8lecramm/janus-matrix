// Minimal blocking HTTP client on top of libcurl. One instance per thread.
#pragma once

#include <atomic>
#include <string>
#include <vector>

struct HttpResponse {
  long status = 0;       // 0 = transport error
  std::string body;
  std::string error;     // transport error description
};

class Http {
 public:
  Http();
  ~Http();
  Http(const Http &) = delete;
  Http &operator=(const Http &) = delete;

  HttpResponse request(const std::string &method, const std::string &url,
                       const std::string &body,
                       const std::vector<std::string> &headers, long timeout_s);

  // Set to true to make in-flight requests on all threads abort quickly.
  static std::atomic<bool> abort_all;

 private:
  void *curl_;
};

// Global init (call once from main before threads start).
void http_global_init();
