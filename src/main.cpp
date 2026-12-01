// janus — a terminal (IRC style) Matrix client with end-to-end encryption.
#include <arpa/inet.h>
#include <langinfo.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include <clocale>
#include <cstdio>
#include <cstring>
#include <iostream>

#include "client.h"
#include "crypto.h"
#include "http.h"
#include "ui.h"

namespace {

std::string ask(const std::string &prompt, bool hidden = false) {
  std::cout << prompt << std::flush;
  termios old{};
  bool restore = false;
  if (hidden && isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &old) == 0) {
    termios t = old;
    t.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
    restore = true;
  }
  std::string line;
  std::getline(std::cin, line);
  if (restore) {
    tcsetattr(STDIN_FILENO, TCSANOW, &old);
    std::cout << "\n";
  }
  if (!std::cin) throw std::runtime_error("aborted");
  return util::trim(line);
}

std::string device_name() {
  char host[256] = {0};
  gethostname(host, sizeof host - 1);
  return std::string("janus on ") + (host[0] ? host : "linux");
}

std::string extract_login_token(const std::string &s) {
  auto p = s.find("loginToken=");
  if (p == std::string::npos) return util::trim(s);
  p += 11;
  auto e = s.find_first_of("& \r\n#", p);
  return s.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

// SSO: open the URL in any browser. If it runs on this machine the redirect
// to our tiny localhost listener completes the login; otherwise the user
// pastes the URL they were redirected to.
std::string sso_login_token(const std::string &hs) {
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  int port = 0;
  if (srv >= 0 && bind(srv, (sockaddr *)&addr, sizeof addr) == 0 && listen(srv, 4) == 0) {
    socklen_t len = sizeof addr;
    getsockname(srv, (sockaddr *)&addr, &len);
    port = ntohs(addr.sin_port);
  }
  std::string redirect = port ? "http://127.0.0.1:" + std::to_string(port) + "/" : "http://localhost/";
  std::cout << "\nOpen this URL in a web browser and log in:\n\n  " << hs
            << "/_matrix/client/v3/login/sso/redirect?redirectUrl=" << util::url_encode(redirect)
            << "\n\nIf the browser runs on another machine, the final page will fail to load: "
               "copy its address\n(it contains loginToken=...) and paste it here.\n> "
            << std::flush;
  std::string token;
  while (token.empty()) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(STDIN_FILENO, &fds);
    if (port) FD_SET(srv, &fds);
    if (select(std::max(srv, STDIN_FILENO) + 1, &fds, nullptr, nullptr, nullptr) < 0) break;
    if (FD_ISSET(STDIN_FILENO, &fds)) {
      std::string line;
      if (!std::getline(std::cin, line)) break;
      token = extract_login_token(line);
    } else if (port && FD_ISSET(srv, &fds)) {
      int cl = accept(srv, nullptr, nullptr);
      if (cl < 0) continue;
      char buf[4096];
      ssize_t n = read(cl, buf, sizeof buf - 1);
      std::string req = n > 0 ? std::string(buf, n) : "";
      std::string first = req.substr(0, req.find('\r'));
      if (first.find("loginToken=") != std::string::npos) token = extract_login_token(first);
      const char *resp = token.empty()
          ? "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nNo login token."
          : "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
            "<h2>Login complete</h2><p>You can close this tab and return to janus.</p>";
      ssize_t w = write(cl, resp, strlen(resp));
      (void)w;
      close(cl);
      if (!token.empty()) std::cout << "\nReceived login token from the browser.\n";
    }
  }
  if (srv >= 0) close(srv);
  if (token.empty()) throw std::runtime_error("no login token");
  return token;
}

void interactive_login(Client &c, std::string mxid, std::string hs) {
  std::cout << "janus " JANUS_VERSION " — log in to Matrix\n\n";
  if (mxid.empty()) mxid = ask("Matrix ID (e.g. @alice:matrix.org): ");
  if (mxid.empty()) throw std::runtime_error("no user given");
  if (mxid[0] != '@') {
    // allow "alice:server" or just "alice" with --homeserver
    mxid = "@" + mxid;
  }
  std::string server = util::server_of(mxid);
  if (hs.empty()) {
    if (server.empty()) throw std::runtime_error("use the full Matrix ID (@user:server) or --homeserver");
    std::cout << "Looking up homeserver for " << server << "…\n";
    hs = c.discover_homeserver(server);
  }
  while (!hs.empty() && hs.back() == '/') hs.pop_back();
  if (!util::starts_with(hs, "http")) hs = "https://" + hs;
  std::cout << "Homeserver: " << hs << "\n";
  json flows = c.login_flows(hs);
  bool pw = false, sso = false;
  for (auto &f : flows.value("flows", json::array())) {
    std::string t = f.value("type", "");
    if (t == "m.login.password") pw = true;
    if (t == "m.login.sso" || t == "m.login.cas") sso = true;
  }
  if (!pw && !sso) throw std::runtime_error("the server offers no supported login method");
  bool use_sso = !pw;
  if (pw && sso) use_sso = util::lower(ask("Log in with [p]assword or [s]ingle sign-on? [p] ")) == "s";
  json body;
  if (use_sso) {
    body = {{"type", "m.login.token"}, {"token", sso_login_token(hs)}};
  } else {
    std::string pass = ask("Password: ", true);
    body = {{"type", "m.login.password"},
            {"identifier", {{"type", "m.id.user"}, {"user", mxid}}},
            {"password", pass}};
  }
  body["initial_device_display_name"] = device_name();
  c.login(hs, body);
  std::cout << "Logged in as " << c.user_id << " (device " << c.device_id << ")\n";
}

void usage() {
  std::cout << "usage: janus [options]\n\n"
               "  -p, --profile NAME     use a separate account profile (default: \"default\")\n"
               "  -u, --user @USER:HS    Matrix ID to log in with\n"
               "  -s, --homeserver URL   homeserver URL (skips .well-known discovery)\n"
               "  -h, --help             show this help\n"
               "  -v, --version          show the version\n\n"
               "Data is stored in $XDG_DATA_HOME/janus/<profile> (~/.local/share/janus).\n"
               "Inside the client press F1 for keys and type /help for commands.\n";
}

}  // namespace

int main(int argc, char **argv) {
  std::string profile = "default", user, hs;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) {
        std::cerr << a << " needs an argument\n";
        exit(2);
      }
      return argv[++i];
    };
    if (a == "-h" || a == "--help") { usage(); return 0; }
    if (a == "-v" || a == "--version") { std::cout << "janus " JANUS_VERSION "\n"; return 0; }
    if (a == "-p" || a == "--profile") profile = next();
    else if (a == "-u" || a == "--user") user = next();
    else if (a == "-s" || a == "--homeserver") hs = next();
    else { std::cerr << "unknown option " << a << "\n"; usage(); return 2; }
  }
  for (char ch : profile)
    if (!isalnum((unsigned char)ch) && ch != '-' && ch != '_') {
      std::cerr << "invalid profile name\n";
      return 2;
    }

  // We need a UTF-8 locale for wide character output; fall back to C.UTF-8.
  setlocale(LC_ALL, "");
  if (strcmp(nl_langinfo(CODESET), "UTF-8") != 0) {
    if (!setlocale(LC_ALL, "C.UTF-8") && !setlocale(LC_ALL, "en_US.UTF-8"))
      std::cerr << "warning: no UTF-8 locale available, non-ASCII text may look wrong\n";
  }
  http_global_init();

  Client c;
  std::string dir = util::data_dir(profile);
  util::log_open(dir + "/janus.log");
  util::log("janus %s starting", JANUS_VERSION);
  std::string err;
  if (!c.open_store(dir, err)) {
    std::cerr << "cannot open database in " << dir << ": " << err << "\n";
    return 1;
  }
  if (!c.load_session()) {
    try {
      interactive_login(c, user, hs);
    } catch (const MatrixError &e) {
      std::cerr << "login failed: " << e.what() << " (" << e.errcode << ")\n";
      return 1;
    } catch (const std::exception &e) {
      std::cerr << "login failed: " << e.what() << "\n";
      return 1;
    }
  }
  try {
    c.crypto = std::make_unique<Crypto>(c);
    c.crypto->load_or_create();
  } catch (const std::exception &e) {
    std::cerr << "encryption setup failed: " << e.what() << "\n";
    return 1;
  }
  c.info("", "janus " JANUS_VERSION " — logged in as " + c.user_id + " (device " + c.device_id +
                 ") on " + c.homeserver);
  c.info("", "Press F1 for keyboard shortcuts, /help for commands. Tab switches panes.");
  c.start();
  {
    UI ui(c);
    ui.run();
  }
  std::cout << "Shutting down…\n" << std::flush;
  c.stop();
  if (c.wipe_on_exit) {
    c.store.close();
    std::string db = dir + "/store.db";
    for (const char *suf : {"", "-wal", "-shm"}) remove((db + suf).c_str());
    std::cout << "Local session data deleted.\n";
  }
  return 0;
}
