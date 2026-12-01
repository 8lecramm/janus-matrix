#include "ui.h"

#include <ncursesw/ncurses.h>
#include <sys/wait.h>
#include <wchar.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cwctype>
#include <functional>

#include "crypto.h"

namespace {

// Custom key codes for Alt/Ctrl + arrows.
constexpr int KEY_ALT_RIGHT = KEY_MAX + 1;
constexpr int KEY_ALT_LEFT = KEY_MAX + 2;

enum Pair {
  P_TITLE = 1, P_STATUS, P_TIME, P_INFO, P_ERROR, P_STATE, P_JOIN, P_PART, P_HL, P_SEP,
  P_CUR, P_UNREAD, P_HLROOM, P_INVITE, P_FOCUS, P_DIALOG, P_E2E, P_WARN, P_DM, P_STATUS_HL,
  P_STATUS_ACT, P_NICK0  // nick colors follow
};

int wwidth(wchar_t c) {
  int w = wcwidth(c);
  return w < 0 ? 1 : w;
}

int swidth(const std::wstring &s, size_t a = 0, size_t b = std::wstring::npos) {
  int w = 0;
  b = std::min(b, s.size());
  for (size_t i = a; i < b; i++) w += wwidth(s[i]);
  return w;
}

// Make untrusted text safe for the terminal: no control characters / escapes.
std::wstring clean_w(const std::wstring &w, bool keep_newlines = true) {
  std::wstring out;
  out.reserve(w.size());
  for (wchar_t c : w) {
    if (c == L'\n') out += keep_newlines ? L'\n' : L' ';
    else if (c == L'\t') out += L"    ";
    else if (c < 0x20 || (c >= 0x7f && c < 0xa0)) out += L'�';
    else if (c == 0x200e || c == 0x200f || (c >= 0x202a && c <= 0x202e) ||
             (c >= 0x2066 && c <= 0x2069))
      continue;  // bidi controls
    else if (wcwidth(c) < 0) out += L'�';
    else out += c;
  }
  return out;
}

std::wstring clean(const std::string &utf8, bool keep_newlines = true) {
  return clean_w(util::to_wide(utf8), keep_newlines);
}

// Wrap text into lines of at most `width` columns. Returns [start, len) ranges.
std::vector<std::pair<size_t, size_t>> wrap_ranges(const std::wstring &s, int width) {
  std::vector<std::pair<size_t, size_t>> out;
  if (width < 1) width = 1;
  size_t start = 0, last_space = std::wstring::npos;
  int cw = 0;
  for (size_t i = 0; i < s.size(); i++) {
    wchar_t ch = s[i];
    if (ch == L'\n') {
      out.push_back({start, i - start});
      start = i + 1;
      cw = 0;
      last_space = std::wstring::npos;
      continue;
    }
    int w = wwidth(ch);
    if (cw + w > width && i > start) {
      if (last_space != std::wstring::npos && last_space > start) {
        out.push_back({start, last_space - start});
        start = last_space + 1;
        cw = swidth(s, start, i);
      } else {
        out.push_back({start, i - start});
        start = i;
        cw = 0;
      }
      last_space = std::wstring::npos;
    }
    if (ch == L' ') last_space = i;
    cw += w;
  }
  out.push_back({start, s.size() - start});
  return out;
}

std::wstring pad_left(const std::wstring &s, int w) {
  int sw = swidth(s);
  if (sw >= w) {
    // truncate, mark with '+'
    std::wstring out;
    int cw = 0;
    for (wchar_t c : s) {
      if (cw + wwidth(c) > w - 1) break;
      out += c;
      cw += wwidth(c);
    }
    out += L'+';
    while (swidth(out) < w) out = L' ' + out;
    return out;
  }
  return std::wstring(w - sw, L' ') + s;
}

std::wstring truncate(const std::wstring &s, int w) {
  if (swidth(s) <= w) return s;
  std::wstring out;
  int cw = 0;
  for (wchar_t c : s) {
    if (cw + wwidth(c) > w - 1) break;
    out += c;
    cw += wwidth(c);
  }
  return out + L"…";
}

const char *HELP[] = {
    "Navigation",
    "  Tab / Shift-Tab     switch pane: input → rooms → chat → members",
    "  Esc                 back to the input line / cancel reply or edit",
    "  Ctrl-N / Ctrl-P     next / previous room   (also Alt-→ / Alt-←)",
    "  Alt-1 … Alt-0       jump to room 1 … 10",
    "  Ctrl-A / Alt-A      jump to the next room with activity",
    "  Ctrl-K              quick room switcher (type to filter)",
    "  PgUp / PgDn         scroll the chat (loads older messages)",
    "  F2 / F3             toggle room list / member list",
    "  Ctrl-L              redraw the screen",
    "  Ctrl-Q / Ctrl-C     quit",
    "",
    "Input line",
    "  Enter               send     Alt-Enter  insert a newline",
    "  ↑ / ↓               input history",
    "  Ctrl-T / Ctrl-Space complete nick or /command",
    "  Ctrl-U / Ctrl-W     clear line / delete word",
    "  Home / End          (also Ctrl-E) start / end of line",
    "",
    "Chat pane (focus with Tab)",
    "  ↑ ↓ / j k           select a message",
    "  r or Enter          reply      e  edit (own)      d  delete",
    "  +                   react      i  message info",
    "  o                   open link / attachment (text files open in a viewer)",
    "  t                   open the message's thread    T  list threads",
    "",
    "Threads: the thread replaces the chat until you close it; what you type",
    "  goes into the thread. Esc Esc closes it.",
    "",
    "Rooms pane: ↑ ↓ Enter     Members pane: Enter whois, q DM, v verify",
    "",
    "Type /help for the list of commands.",
};

const char *CMD_NAMES[] = {"accept", "backup", "ban", "bootstrap", "clear", "create", "crypto",
                           "decline", "delete", "deop", "devices", "edit", "encrypt", "exit",
                           "goto", "help", "history", "invite", "join", "keys", "kick", "leave",
                           "logout", "me", "msg", "names", "nick", "notice", "op", "open", "part",
                           "query", "quit", "react", "recovery", "redact", "rekey", "reply",
                           "secrets", "sort", "thread", "threads", "topic", "unban", "verify",
                           "whois"};

}  // namespace

UI::UI(Client &c) : c_(c) {
  initscr();
  raw();
  noecho();
  nonl();
  keypad(stdscr, TRUE);
  set_escdelay(25);
  timeout(50);
  // Terminals differ in what they send for cursor keys (normal vs. application
  // mode, rxvt, linux console). Teach ncurses the common variants.
  struct { const char *seq; int key; } extra[] = {
      {"\033[A", KEY_UP},      {"\033[B", KEY_DOWN},   {"\033[C", KEY_RIGHT},
      {"\033[D", KEY_LEFT},    {"\033OA", KEY_UP},     {"\033OB", KEY_DOWN},
      {"\033OC", KEY_RIGHT},   {"\033OD", KEY_LEFT},   {"\033[H", KEY_HOME},
      {"\033[F", KEY_END},     {"\033OH", KEY_HOME},   {"\033OF", KEY_END},
      {"\033[1~", KEY_HOME},   {"\033[4~", KEY_END},   {"\033[7~", KEY_HOME},
      {"\033[8~", KEY_END},    {"\033[3~", KEY_DC},    {"\033[5~", KEY_PPAGE},
      {"\033[6~", KEY_NPAGE},  {"\033[Z", KEY_BTAB},   {"\033[1;3C", KEY_ALT_RIGHT},
      {"\033[1;3D", KEY_ALT_LEFT}, {"\033[1;5C", KEY_ALT_RIGHT}, {"\033[1;5D", KEY_ALT_LEFT},
  };
  for (auto &e : extra)
    if (key_defined(e.seq) <= 0) define_key(e.seq, e.key);
  init_colors();
  sort_by_name_ = c_.store.get("ui_sort").value_or("") == "name";
}

UI::~UI() { endwin(); }

void UI::init_colors() {
  colors_ = has_colors() && !getenv("NO_COLOR");
  if (!colors_) return;
  start_color();
  use_default_colors();
  short bg = -1;
  init_pair(P_TITLE, COLOR_WHITE, COLOR_BLUE);
  init_pair(P_STATUS, COLOR_WHITE, COLOR_BLUE);
  init_pair(P_TIME, COLORS >= 256 ? 244 : COLOR_WHITE, bg);
  init_pair(P_INFO, COLOR_CYAN, bg);
  init_pair(P_ERROR, COLOR_RED, bg);
  init_pair(P_STATE, COLORS >= 256 ? 245 : COLOR_WHITE, bg);
  init_pair(P_JOIN, COLOR_GREEN, bg);
  init_pair(P_PART, COLOR_RED, bg);
  init_pair(P_HL, COLOR_BLACK, COLOR_YELLOW);
  init_pair(P_SEP, COLOR_BLUE, bg);
  init_pair(P_CUR, COLOR_BLACK, COLOR_CYAN);
  init_pair(P_UNREAD, COLOR_WHITE, bg);
  init_pair(P_HLROOM, COLOR_MAGENTA, bg);
  init_pair(P_INVITE, COLOR_YELLOW, bg);
  init_pair(P_FOCUS, COLOR_BLACK, COLOR_GREEN);
  init_pair(P_DIALOG, COLOR_CYAN, bg);
  init_pair(P_E2E, COLOR_GREEN, bg);
  init_pair(P_WARN, COLOR_YELLOW, bg);
  init_pair(P_DM, COLOR_CYAN, bg);
  init_pair(P_STATUS_HL, COLOR_MAGENTA, COLOR_BLUE);
  init_pair(P_STATUS_ACT, COLOR_YELLOW, COLOR_BLUE);
  std::vector<short> pal;
  if (COLORS >= 256) pal = {33, 39, 70, 72, 136, 166, 168, 170, 172, 178, 133, 161, 202, 208, 75, 114};
  else if (COLORS >= 16) pal = {9, 10, 11, 12, 13, 14, 2, 3, 5, 6};
  else pal = {COLOR_RED, COLOR_GREEN, COLOR_YELLOW, COLOR_MAGENTA, COLOR_CYAN};
  for (size_t i = 0; i < pal.size() && P_NICK0 + (int)i < COLOR_PAIRS; i++)
    init_pair(P_NICK0 + i, pal[i], bg);
  nick_colors_ = (int)pal.size();
}

unsigned UI::A(int pair, unsigned extra) const {
  return colors_ ? (COLOR_PAIR(pair) | extra) : extra;
}

int UI::nick_pair(const std::string &user) const {
  if (!nick_colors_) return 0;
  uint32_t h = 2166136261u;
  for (unsigned char ch : user) h = (h ^ ch) * 16777619u;
  return P_NICK0 + (int)(h % nick_colors_);
}

int UI::put(int y, int x, const std::wstring &s, int maxw, unsigned attr) {
  if (maxw <= 0) return 0;
  int w = 0;
  size_t n = 0;
  for (; n < s.size(); n++) {
    int cw = wwidth(s[n]);
    if (w + cw > maxw) break;
    w += cw;
  }
  attrset(attr);
  mvaddnwstr(y, x, s.c_str(), (int)n);
  attrset(A_NORMAL);
  return w;
}

// ---------------------------------------------------------------------------
// lists
// ---------------------------------------------------------------------------

void UI::build_room_list() {
  items_.clear();
  RoomItem st;
  st.name = "status";
  items_.push_back(st);
  struct Tmp {
    RoomItem it;
    int group;
    int64_t act;
  };
  std::vector<Tmp> v;
  for (auto &[id, r] : c_.rooms) {
    Tmp t;
    t.it.id = id;
    t.it.name = r.display_name(c_.user_id);
    t.it.unread = r.unread;
    t.it.highlights = r.highlights;
    t.it.invite = r.membership == "invite";
    t.it.direct = r.is_direct;
    t.it.encrypted = r.encrypted;
    t.group = t.it.invite ? 0 : r.tags.count("m.favourite") ? 1 : r.tags.count("m.lowpriority") ? 4
                                                                    : r.is_direct ? 2 : 3;
    t.act = r.last_activity;
    v.push_back(t);
  }
  bool by_name = sort_by_name_;
  std::sort(v.begin(), v.end(), [by_name](const Tmp &a, const Tmp &b) {
    if (a.group != b.group) return a.group < b.group;
    if (!by_name && a.act != b.act) return a.act > b.act;
    return util::lower(a.it.name) < util::lower(b.it.name);
  });
  for (auto &t : v) items_.push_back(t.it);
}

void UI::build_member_list() {
  members_.clear();
  auto it = c_.rooms.find(current_);
  if (it == c_.rooms.end()) return;
  for (auto &[uid, m] : it->second.members)
    members_.push_back({uid, m.name.empty() ? uid : m.name, it->second.power_of(uid),
                        m.membership == "invite"});
  std::sort(members_.begin(), members_.end(), [](const MemberItem &a, const MemberItem &b) {
    if (a.invited != b.invited) return !a.invited;
    if (a.power != b.power) return a.power > b.power;
    return util::lower(a.name) < util::lower(b.name);
  });
}

const std::deque<TimelineEvent> *UI::current_timeline() { return timeline_for(in_thread()); }

const std::deque<TimelineEvent> *UI::timeline_for(bool thread) {
  if (current_.empty()) return &c_.status_log;
  auto it = c_.rooms.find(current_);
  if (it == c_.rooms.end()) return nullptr;
  Room &r = it->second;
  if (!thread || thread_.empty()) return &r.timeline;
  // The thread view: its root followed by the replies.
  thread_tl_.clear();
  auto th = r.threads.find(thread_);
  const TimelineEvent *root = nullptr;
  for (auto e = r.timeline.rbegin(); e != r.timeline.rend() && !root; ++e)
    if (e->event_id == thread_) root = &*e;
  if (!root && th != r.threads.end() && th->second.have_root) root = &th->second.root;
  if (root) thread_tl_.push_back(*root);
  if (th != r.threads.end()) thread_tl_.insert(thread_tl_.end(), th->second.events.begin(), th->second.events.end());
  return &thread_tl_;
}

std::vector<std::string> UI::thread_list() {
  std::vector<std::pair<int64_t, std::string>> v;
  auto it = c_.rooms.find(current_);
  if (it == c_.rooms.end()) return {};
  for (auto &[root, t] : it->second.threads)
    if (t.replies() > 0) v.push_back({t.latest_ts, root});
  std::sort(v.rbegin(), v.rend());
  std::vector<std::string> out;
  for (auto &p : v) out.push_back(p.second);
  return out;
}

// ---------------------------------------------------------------------------
// drawing
// ---------------------------------------------------------------------------

void UI::draw() {
  std::lock_guard<std::mutex> l(c_.mtx);
  if (!current_.empty() && !c_.rooms.count(current_)) current_.clear();
  build_room_list();
  build_member_list();
  erase();
  int W = COLS, H = LINES;
  if (W < 30 || H < 8) {
    put(0, 0, L"Terminal too small", W, A_BOLD);
    refresh();
    return;
  }
  int rooms_w = show_rooms_ ? std::clamp(W / 6, 16, 28) : 0;
  int mem_w = (show_members_ && !current_.empty() && W >= 80) ? std::clamp(W / 7, 16, 26) : 0;
  int mid_h = H - 3;
  int chat_x = rooms_w ? rooms_w + 1 : 0;
  int chat_w = W - chat_x - (mem_w ? mem_w + 1 : 0);
  if (!thread_.empty() && current_.empty()) thread_.clear();
  if (thread_.empty() && focus_ == F_THREAD) focus_ = F_INPUT;
  draw_title(W);
  if (rooms_w) {
    draw_rooms(0, 1, rooms_w, mid_h);
    attrset(A(P_SEP));
    mvvline(1, rooms_w, ACS_VLINE, mid_h);
    attrset(A_NORMAL);
  }
  // An open thread covers the room's chat completely.
  if (!thread_.empty() && focus_ == F_CHAT) focus_ = F_THREAD;
  draw_chat(chat_x, 1, chat_w, mid_h, !thread_.empty());
  if (mem_w) {
    attrset(A(P_SEP));
    mvvline(1, W - mem_w - 1, ACS_VLINE, mid_h);
    attrset(A_NORMAL);
    draw_members(W - mem_w, 1, mem_w, mid_h);
  }
  draw_status(H - 2, W);
  draw_input(H - 1, W);
  draw_overlay();
  refresh();
}

void UI::draw_title(int w) {
  unsigned a = focus_ == F_CHAT ? A(P_FOCUS, A_BOLD) : A(P_TITLE, colors_ ? 0 : A_REVERSE);
  put(0, 0, std::wstring(w, L' '), w, a);
  std::wstring t;
  if (current_.empty()) {
    t = L" janus " + util::to_wide(JANUS_VERSION) + L" — status buffer";
  } else {
    Room &r = c_.rooms[current_];
    t = L" " + clean(r.display_name(c_.user_id), false);
    if (!r.topic.empty()) t += L" │ " + clean(r.topic, false);
  }
  std::wstring right;
  if (!current_.empty()) {
    Room &r = c_.rooms[current_];
    right = r.encrypted ? L" [E2EE] " : L" [unencrypted] ";
    right = L" " + std::to_wstring(std::max(r.joined_count, (int)r.members.size())) + L" users" + right;
  }
  int rw = swidth(right);
  put(0, 0, t, w - rw - 1, a | A_BOLD);
  if (!right.empty()) {
    unsigned ra = a;
    put(0, w - rw, right, rw, ra);
  }
}

void UI::draw_rooms(int x, int y, int w, int h) {
  bool foc = focus_ == F_ROOMS;
  unsigned ha = foc ? A(P_FOCUS, A_BOLD) : A(P_TITLE, colors_ ? 0 : A_REVERSE);
  put(y, x, std::wstring(w, L' '), w, ha);
  put(y, x, L" Rooms (" + std::to_wstring(items_.size() - 1) + L")", w, ha);
  int lh = h - 1;
  room_sel_ = std::clamp(room_sel_, 0, (int)items_.size() - 1);
  if (room_sel_ < room_scroll_) room_scroll_ = room_sel_;
  if (room_sel_ >= room_scroll_ + lh) room_scroll_ = room_sel_ - lh + 1;
  for (int i = 0; i < lh && room_scroll_ + i < (int)items_.size(); i++) {
    int idx = room_scroll_ + i;
    const RoomItem &it = items_[idx];
    bool cur = it.id == current_;
    unsigned a = A_NORMAL;
    if (it.invite) a = A(P_INVITE);
    else if (it.highlights > 0) a = A(P_HLROOM, A_BOLD);
    else if (it.unread > 0) a = A(P_UNREAD, A_BOLD);
    else if (it.direct) a = A(P_DM);
    if (idx == 0) a = A(P_INFO);
    if (cur) a = A(P_CUR, colors_ ? 0 : A_REVERSE);
    if (foc && idx == room_sel_) a |= A_REVERSE;
    std::wstring num = idx <= 99 ? std::to_wstring(idx) : L"";
    num = pad_left(num, 2) + L" ";
    std::wstring cnt;
    if (it.invite) cnt = L" inv";
    else if (it.unread > 0) cnt = L" " + std::to_wstring(it.unread);
    std::wstring name = clean(it.name, false);
    put(y + 1 + i, x, std::wstring(w, L' '), w, a);
    int used = put(y + 1 + i, x, num, w, (cur || (foc && idx == room_sel_)) ? a : A(P_TIME));
    int cw = swidth(cnt);
    put(y + 1 + i, x + used, truncate(name, w - used - cw), w - used - cw, a);
    if (cw) put(y + 1 + i, x + w - cw, cnt, cw, a);
  }
}

std::vector<UI::Line> UI::format_event(const Room *room, const TimelineEvent &e, int idx,
                                       int width, const std::deque<TimelineEvent> &tl,
                                       bool in_thread) {
  std::vector<Line> out;
  int nick_w = std::clamp(width / 6, 6, 16);
  std::wstring time = util::to_wide(util::fmt_time(e.ts, "%H:%M")) + L" ";
  int prefix_w = swidth(time) + nick_w + 3;
  int body_w = std::max(10, width - prefix_w);

  std::wstring nick;
  int nick_pair_id = 0;
  unsigned nick_attr = 0;
  std::wstring text;
  std::vector<Span> spans;
  auto add = [&](const std::wstring &s, int pair, unsigned attr = 0) {
    spans.push_back({text.size(), s.size(), pair, attr});
    text += s;
  };
  std::string sender_name = room ? room->member_name(e.sender) : e.sender;
  unsigned body_attr = e.pending ? A_DIM : 0;

  switch (e.kind) {
    case TimelineEvent::MSG:
      nick = clean(sender_name, false);
      nick_pair_id = nick_pair(e.sender);
      nick_attr = e.sender == c_.user_id ? A_BOLD : 0;
      if (e.highlight) {
        nick_pair_id = P_HL;
        body_attr |= A_BOLD;
      }
      break;
    case TimelineEvent::EMOTE:
      nick = L"*";
      nick_pair_id = P_STATE;
      add(clean(sender_name, false) + L" ", nick_pair(e.sender), A_BOLD);
      break;
    case TimelineEvent::NOTICE:
      nick = L"-" + clean(sender_name, false) + L"-";
      nick_pair_id = nick_pair(e.sender);
      body_attr |= A_DIM;
      break;
    case TimelineEvent::STATE: {
      bool join = e.body.find(" joined") != std::string::npos;
      bool part = e.body.find(" left") != std::string::npos || e.body.find(" kicked") != std::string::npos ||
                  e.body.find(" banned") != std::string::npos;
      nick = join ? L"-->" : part ? L"<--" : L"--";
      nick_pair_id = join ? P_JOIN : part ? P_PART : P_STATE;
      break;
    }
    case TimelineEvent::INFO:
      nick = L"--";
      nick_pair_id = P_INFO;
      break;
    case TimelineEvent::ERROR:
      nick = L"!!";
      nick_pair_id = P_ERROR;
      nick_attr = A_BOLD;
      break;
    case TimelineEvent::UTD:
      nick = clean(sender_name, false);
      nick_pair_id = nick_pair(e.sender);
      break;
  }

  // reply context goes on the first line, the message itself below it
  if (!e.reply_to.empty()) {
    std::wstring ctx = L"↳ ";
    const TimelineEvent *target = nullptr;
    for (auto it = tl.rbegin(); it != tl.rend(); ++it)
      if (it->event_id == e.reply_to) {
        target = &*it;
        break;
      }
    if (target)
      ctx += clean(room ? room->member_name(target->sender) : target->sender, false) + L": " +
             truncate(clean(target->body, false), std::max(10, body_w - 20));
    else
      ctx += L"(reply to an older message)";
    add(truncate(ctx, body_w) + L"\n", P_STATE, A_DIM);
  }

  int body_pair = 0;
  if (e.kind == TimelineEvent::STATE) body_pair = P_STATE;
  else if (e.kind == TimelineEvent::INFO) body_pair = P_INFO;
  else if (e.kind == TimelineEvent::ERROR) body_pair = P_ERROR;
  else if (e.kind == TimelineEvent::UTD) {
    body_pair = P_ERROR;
    body_attr |= A_DIM;
  }
  // underline links
  std::wstring body = clean(e.body);
  size_t pos = 0;
  if (!e.links.empty() || !e.media.is_null()) {
    for (size_t a; (a = body.find(L"http", pos)) != std::wstring::npos;) {
      if (body.compare(a, 7, L"http://") != 0 && body.compare(a, 8, L"https://") != 0) {
        pos = a + 4;
        continue;
      }
      size_t b = a;
      while (b < body.size() && !iswspace(body[b]) && body[b] != L'<' && body[b] != L'>' && body[b] != L'"') b++;
      if (a > pos) add(body.substr(pos, a - pos), body_pair, body_attr);
      add(body.substr(a, b - a), body_pair, body_attr | A_UNDERLINE);
      pos = b;
    }
  }
  add(body.substr(pos), body_pair, body_attr);
  if (e.edited) add(L" (edited)", P_STATE, A_DIM);
  if (e.pending) add(L" …", P_STATE, A_DIM);
  if (e.failed) add(L" (failed to send)", P_ERROR, A_BOLD);
  if (!e.trust.empty()) add(L" [⚠ " + clean(e.trust, false) + L"]", P_WARN, 0);
  if (!e.reactions.empty()) {
    std::wstring r = L"\n";
    for (auto &[k, users] : e.reactions) {
      bool mine = users.count(c_.user_id) > 0;
      r += L"[" + clean(k, false) + L" " + std::to_wstring(users.size()) + (mine ? L"*" : L"") + L"] ";
    }
    add(r, P_STATE, 0);
  }
  if (room && !in_thread && !e.event_id.empty()) {
    auto th = room->threads.find(e.event_id);
    if (th != room->threads.end() && th->second.replies() > 0) {
      int n = th->second.replies();
      std::wstring t = L"\n» " + std::to_wstring(n) + (n == 1 ? L" reply" : L" replies") + L" in thread";
      if (!th->second.latest_sender.empty())
        t += L", last by " + clean(room->member_name(th->second.latest_sender), false) + L" " +
             util::to_wide(util::fmt_time(th->second.latest_ts, "%H:%M"));
      add(t, P_INFO, A_BOLD);
    }
  }

  auto ranges = wrap_ranges(text, body_w);
  for (size_t li = 0; li < ranges.size(); li++) {
    Line l;
    l.ev = idx;
    if (li == 0) {
      std::wstring nk = pad_left(nick, nick_w);
      l.prefix_text = time + nk + L" │ ";
      l.prefix = {{0, time.size(), P_TIME, 0},
                  {time.size(), nk.size(), nick_pair_id, nick_attr},
                  {time.size() + nk.size() + 1, 1, P_SEP, 0}};
    } else {
      l.prefix_text = std::wstring(prefix_w - 3, L' ') + L" │ ";
      l.prefix = {{(size_t)prefix_w - 2, 1, P_SEP, 0}};
    }
    size_t a = ranges[li].first, n = ranges[li].second;
    l.text = text.substr(a, n);
    for (auto &s : spans) {
      size_t s0 = std::max(s.start, a), s1 = std::min(s.start + s.len, a + n);
      if (s0 < s1) l.spans.push_back({s0 - a, s1 - s0, s.pair, s.attr});
    }
    out.push_back(l);
  }
  return out;
}

void UI::put_line(int y, int x, int w, const Line &l, bool selected) {
  unsigned extra = selected ? A_REVERSE : 0;
  int used = 0;
  size_t pos = 0;
  std::vector<Span> pre = l.prefix;
  std::sort(pre.begin(), pre.end(), [](const Span &a, const Span &b) { return a.start < b.start; });
  for (auto &s : pre) {
    if (s.start > pos) used += put(y, x + used, l.prefix_text.substr(pos, s.start - pos), w - used, extra);
    used += put(y, x + used, l.prefix_text.substr(s.start, s.len), w - used, A(s.pair, s.attr) | extra);
    pos = s.start + s.len;
  }
  if (pos < l.prefix_text.size()) used += put(y, x + used, l.prefix_text.substr(pos), w - used, extra);
  pos = 0;
  for (auto &s : l.spans) {
    if (s.start > pos) used += put(y, x + used, l.text.substr(pos, s.start - pos), w - used, extra);
    used += put(y, x + used, l.text.substr(s.start, s.len), w - used,
                (s.pair ? A(s.pair, s.attr) : s.attr) | extra);
    pos = s.start + s.len;
  }
  if (pos < l.text.size()) used += put(y, x + used, l.text.substr(pos), w - used, extra);
  if (selected && used < w) put(y, x + used, std::wstring(w - used, L' '), w - used, extra);
}

void UI::draw_chat(int x, int y, int w, int h, bool thread) {
  const auto *tl = timeline_for(thread);
  if (!tl) return;
  Room *room = current_.empty() ? nullptr : &c_.rooms[current_];
  ChatView &v = thread ? thr_ : main_;
  Thread *th = nullptr;
  if (thread) {
    // header line: what this pane is and how to leave it
    th = &room->threads[thread_];
    bool foc = focus_ == F_THREAD;
    unsigned ha = foc ? A(P_FOCUS, A_BOLD) : A(P_TITLE, colors_ ? 0 : A_REVERSE);
    std::wstring head = L" Thread";
    if (!tl->empty() && (*tl)[0].event_id == thread_)
      head += L" · " + clean(room->member_name((*tl)[0].sender), false) + L": " + clean((*tl)[0].body, false);
    std::wstring right = L" " + std::to_wstring(th->replies()) + L" replies · Esc Esc closes ";
    put(y, x, std::wstring(w, L' '), w, ha);
    int rw = swidth(right) < w / 2 ? swidth(right) : 0;
    put(y, x, truncate(head, w - rw - 1), w - rw - 1, ha);
    if (rw) put(y, x + w - rw, right, rw, ha);
    y++;
    h--;
  }
  v.height = h;
  int n = (int)tl->size();
  int &sel_ = v.sel, &scroll_ = v.scroll;
  if (sel_ >= n) sel_ = n - 1;
  bool selecting = focus_ == (thread ? F_THREAD : F_CHAT) && sel_ >= 0;

  // Build lines from the bottom up.
  std::vector<std::vector<Line>> blocks;
  int total = 0;
  int sel_top = -1, sel_bottom = -1;  // in lines from bottom
  bool reached_top = true;
  for (int i = n - 1; i >= 0; i--) {
    const TimelineEvent &e = (*tl)[i];
    auto lines = format_event(room, e, i, w, *tl, thread);
    // day separator when the date changes
    if (i > 0) {
      std::string d1 = util::fmt_time((*tl)[i - 1].ts, "%Y%m%d"), d2 = util::fmt_time(e.ts, "%Y%m%d");
      if (d1 != d2) {
        Line sep;
        std::wstring label = L"── " + util::to_wide(util::fmt_time(e.ts, "%A, %d %B %Y")) + L" ──";
        int pad = std::max(0, (w - swidth(label)) / 2);
        sep.text = std::wstring(pad, L' ') + label;
        sep.spans = {{0, sep.text.size(), P_SEP, 0}};
        lines.insert(lines.begin(), sep);
      }
    }
    if (i == sel_) {
      sel_bottom = total;
      sel_top = total + (int)lines.size() - 1;
    }
    total += (int)lines.size();
    blocks.push_back(std::move(lines));
    bool need_more = total < h + scroll_ || (selecting && i > sel_);
    if (!need_more) {
      reached_top = i == 0;
      if (i > 0) reached_top = false;
      break;
    }
  }
  if (selecting && sel_top >= 0) {
    if (sel_bottom < scroll_) scroll_ = sel_bottom;
    if (sel_top >= scroll_ + h) scroll_ = sel_top - h + 1;
  }
  v.max_scroll = std::max(0, total - h);
  bool more = thread ? !th->end && !th->loading : room && !room->history_end && !room->history_loading;
  if (reached_top && more && total < h + scroll_ + 1 && util::now_ms() - v.history_req > 1000) {
    v.history_req = util::now_ms();
    std::string id = current_, root = thread_;
    Client *cl = &c_;
    // runs outside our lock
    if (thread) cl->post([cl, id, root] { cl->load_thread(id, root); });
    else cl->post([cl, id] { cl->load_history(id); });
  }
  if (reached_top && scroll_ > v.max_scroll) scroll_ = v.max_scroll;

  // Paint: line index 0 = bottom-most.
  int row = y + h - 1, skipped = 0;
  for (auto &blk : blocks) {
    for (int li = (int)blk.size() - 1; li >= 0; li--) {
      if (skipped < scroll_) {
        skipped++;
        continue;
      }
      if (row < y) break;
      bool sel = selecting && blk[li].ev == sel_;
      put_line(row, x, w, blk[li], sel);
      row--;
    }
    if (row < y) break;
  }
  if (row >= y && reached_top) {
    std::wstring msg;
    if (thread) {
      if (th->loading) msg = L"loading thread…";
      else if (tl->empty() || (*tl)[0].event_id != thread_) msg = L"(thread root not loaded)";
    } else if (room && room->history_loading) msg = L"loading history…";
    else if (room && room->history_end) msg = L"── beginning of the conversation ──";
    if (!msg.empty()) put(row, x + std::max(0, (w - swidth(msg)) / 2), msg, w, A(P_STATE, A_DIM));
  }
  if (scroll_ > 0) {
    std::wstring m = L" ↓ " + std::to_wstring(scroll_) + L" more ";
    put(y + h - 1, x + w - swidth(m), m, swidth(m), A(P_STATUS_ACT, A_REVERSE));
  }
}

void UI::draw_members(int x, int y, int w, int h) {
  bool foc = focus_ == F_MEMBERS;
  unsigned ha = foc ? A(P_FOCUS, A_BOLD) : A(P_TITLE, colors_ ? 0 : A_REVERSE);
  put(y, x, std::wstring(w, L' '), w, ha);
  put(y, x, L" Members (" + std::to_wstring(members_.size()) + L")", w, ha);
  int lh = h - 1;
  member_sel_ = std::clamp(member_sel_, 0, std::max(0, (int)members_.size() - 1));
  if (member_sel_ < member_scroll_) member_scroll_ = member_sel_;
  if (member_sel_ >= member_scroll_ + lh) member_scroll_ = member_sel_ - lh + 1;
  for (int i = 0; i < lh && member_scroll_ + i < (int)members_.size(); i++) {
    int idx = member_scroll_ + i;
    const MemberItem &m = members_[idx];
    bool sel = foc && idx == member_sel_;
    unsigned ex = sel ? A_REVERSE : 0;
    int row = y + 1 + i, used = 0;
    if (sel) put(row, x, std::wstring(w, L' '), w, ex);
    std::wstring pfx = m.power >= 100 ? L"@" : m.power >= 50 ? L"+" : L" ";
    used += put(row, x, pfx, 1, A(m.power >= 100 ? P_ERROR : P_WARN, A_BOLD) | ex);
    int t = c_.crypto ? c_.crypto->trust_cached(m.user_id) : 0;
    std::wstring mark = t == 1 ? L"✓" : t == 2 ? L"!" : L" ";
    used += put(row, x + used, mark, 1, A(t == 1 ? P_E2E : P_ERROR, A_BOLD) | ex);
    std::wstring name = clean(m.name, false);
    if (m.invited) name += L" (inv)";
    put(row, x + used, truncate(name, w - used), w - used,
        (m.invited ? A(P_STATE, A_DIM) : A(nick_pair(m.user_id))) | ex);
  }
  if (members_.empty()) put(y + 1, x + 1, L"(loading…)", w - 1, A(P_STATE, A_DIM));
}

void UI::draw_status(int y, int w) {
  unsigned a = A(P_STATUS, colors_ ? 0 : A_REVERSE);
  put(y, 0, std::wstring(w, L' '), w, a);
  int x = 0;
  auto seg = [&](const std::wstring &s, unsigned attr) { x += put(y, x, s, w - x, attr); };
  seg(L"[" + util::to_wide(util::fmt_time(util::now_ms(), "%H:%M")) + L"] ", a);
  std::string me = c_.my_name.empty() ? c_.user_id : c_.my_name;
  seg(L"[" + clean(me, false) + L"] ", a);
  int cur_idx = 0;
  for (size_t i = 0; i < items_.size(); i++)
    if (items_[i].id == current_) cur_idx = (int)i;
  seg(L"[" + std::to_wstring(cur_idx) + L":" + truncate(clean(items_[cur_idx].name, false), 24) + L"] ", a | A_BOLD);
  // activity
  std::vector<std::pair<int, bool>> act;
  for (size_t i = 1; i < items_.size(); i++)
    if (items_[i].id != current_ && (items_[i].unread > 0 || items_[i].highlights > 0 || items_[i].invite))
      act.push_back({(int)i, items_[i].highlights > 0});
  if (!act.empty()) {
    seg(L"[Act: ", a);
    for (size_t i = 0; i < act.size() && i < 12; i++) {
      if (i) seg(L",", a);
      seg(std::to_wstring(act[i].first), act[i].second ? A(P_STATUS_HL, A_BOLD) : A(P_STATUS_ACT, A_BOLD));
    }
    seg(L"] ", a);
  }
  if (!current_.empty()) {
    auto &r = c_.rooms[current_];
    if (!r.typing.empty()) {
      std::wstring t;
      for (auto &u : r.typing) t += (t.empty() ? L"" : L", ") + clean(r.member_name(u), false);
      seg(L"[typing: " + truncate(t, 30) + L"] ", a);
    }
  }
  // right side: sync + crypto state
  std::wstring right;
  if (c_.crypto && c_.initial_sync_done && c_.crypto->trust_cached(c_.user_id) == 0)
    right += L"[session unverified] ";
  right += L"[" + clean(c_.sync_state, false) + L"]";
  int rw = swidth(right);
  if (x + rw < w) {
    unsigned ra = c_.sync_state == "connected" ? a : A(P_STATUS_ACT, A_BOLD);
    put(y, w - rw, right, rw, ra);
  }
}

void UI::draw_input(int y, int w) {
  std::wstring prompt;
  const std::wstring *buf = &input_;
  std::wstring masked;
  if (prompt_) {
    prompt = clean(prompt_->title, false) + L": ";
    masked = std::wstring(prompt_input_.size(), L'*');
    buf = prompt_->masked ? &masked : &prompt_input_;
  } else {
    std::string tag;
    if (!edit_of_.empty()) tag = "[edit] ";
    else if (!reply_to_.empty()) tag = "[reply to " + reply_label_ + "] ";
    if (!react_to_.empty()) tag = "[react] ";
    else if (!thread_.empty() && edit_of_.empty())
      tag = "[thread] " + tag;
    std::string name = current_.empty() ? "status" : c_.rooms[current_].display_name(c_.user_id);
    prompt = clean(tag, false) + L"[" + truncate(clean(name, false), 20) + L"] ";
  }
  unsigned pa = prompt_ ? A(P_WARN, A_BOLD) : (focus_ == F_INPUT ? A(P_INFO, A_BOLD) : A(P_STATE));
  int pw = put(y, 0, prompt, w / 2, pa);
  int avail = w - pw - 1;
  size_t cur = prompt_ ? prompt_input_.size() : cur_;
  // horizontal scroll so the cursor is visible
  std::wstring shown;
  for (wchar_t ch : *buf) shown += ch == L'\n' ? L'↵' : ch;
  size_t start = 0;
  while (swidth(shown, start, cur) > avail - 1 && start < cur) start++;
  put(y, pw, shown.substr(start), avail, A_NORMAL);
  bool cursor_visible = (focus_ == F_INPUT || prompt_) && dialogs_.empty() && !show_help_;
  if (switcher_ || thread_list_ || pager_) cursor_visible = false;
  curs_set(cursor_visible ? 1 : 0);
  if (cursor_visible) move(y, pw + swidth(shown, start, cur));
}

void UI::draw_box(int y, int x, int h, int w, const std::wstring &title) {
  unsigned b = A(P_DIALOG, A_BOLD);
  for (int r = 0; r < h; r++) put(y + r, x, std::wstring(w, L' '), w, A_NORMAL);
  attrset(b);
  mvaddch(y, x, ACS_ULCORNER);
  mvaddch(y, x + w - 1, ACS_URCORNER);
  mvaddch(y + h - 1, x, ACS_LLCORNER);
  mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
  mvhline(y, x + 1, ACS_HLINE, w - 2);
  mvhline(y + h - 1, x + 1, ACS_HLINE, w - 2);
  mvvline(y + 1, x, ACS_VLINE, h - 2);
  mvvline(y + 1, x + w - 1, ACS_VLINE, h - 2);
  attrset(A_NORMAL);
  if (!title.empty()) put(y, x + 2, L" " + title + L" ", w - 4, b);
}

void UI::draw_overlay() {
  int W = COLS, H = LINES;
  if (show_help_) {
    int n = sizeof(HELP) / sizeof(HELP[0]);
    int bw = std::min(W - 2, 78), bh = std::min(H - 4, n + 4);
    int bx = (W - bw) / 2, by = (H - bh) / 2;
    draw_box(by, bx, bh, bw, L"Keyboard shortcuts");
    for (int i = 0; i < n && i < bh - 4; i++) {
      std::wstring s = util::to_wide(HELP[i]);
      bool head = HELP[i][0] && HELP[i][0] != ' ';
      put(by + 1 + i, bx + 2, s, bw - 4, head ? A(P_INFO, A_BOLD) : A_NORMAL);
    }
    put(by + bh - 2, bx + 2, L"Press any key to close", bw - 4, A(P_STATE, A_DIM));
    return;
  }
  if (pager_) draw_pager();
  if (thread_list_ && !current_.empty()) draw_thread_list();
  if (switcher_) {
    std::vector<int> matches;
    for (size_t i = 0; i < items_.size(); i++)
      if (sw_filter_.empty() || util::icontains(items_[i].name, util::to_utf8(sw_filter_)) ||
          util::icontains(items_[i].id, util::to_utf8(sw_filter_)))
        matches.push_back((int)i);
    int bw = std::min(W - 4, 60), bh = std::min(H - 4, 18);
    int bx = (W - bw) / 2, by = (H - bh) / 2;
    draw_box(by, bx, bh, bw, L"Switch room");
    put(by + 1, bx + 2, L"> " + sw_filter_, bw - 4, A(P_WARN, A_BOLD));
    sw_sel_ = std::clamp(sw_sel_, 0, std::max(0, (int)matches.size() - 1));
    int lh = bh - 3, top = std::max(0, sw_sel_ - lh + 1);
    for (int i = 0; i < lh && top + i < (int)matches.size(); i++) {
      const RoomItem &it = items_[matches[top + i]];
      bool s = top + i == sw_sel_;
      std::wstring label = pad_left(std::to_wstring(matches[top + i]), 3) + L" " + clean(it.name, false);
      if (it.unread) label += L" (" + std::to_wstring(it.unread) + L")";
      put(by + 2 + i, bx + 2, std::wstring(bw - 4, L' '), bw - 4, s ? A_REVERSE : A_NORMAL);
      put(by + 2 + i, bx + 2, label, bw - 4, (s ? A_REVERSE : 0) | (it.highlights ? A(P_HLROOM) : 0));
    }
    return;
  }
  if (!dialogs_.empty()) {
    const UiRequest &d = dialogs_.front();
    int content_w = swidth(clean(d.title, false)) + 6;
    std::vector<std::wstring> lines;
    for (auto &l : d.lines) {
      lines.push_back(clean(l, false));
      content_w = std::max(content_w, swidth(lines.back()) + 4);
    }
    std::wstring opts;
    for (auto &[k, label] : d.options) {
      std::wstring key = k == '\n' ? L"Enter" : std::wstring(1, (wchar_t)k);
      opts += L"[" + key + L"] " + clean(label, false) + L"   ";
    }
    opts += L"[Esc] close";
    content_w = std::max(content_w, swidth(opts) + 4);
    int bw = std::min(W - 2, content_w), bh = std::min(H - 4, (int)lines.size() + 4);
    int bx = (W - bw) / 2, by = (H - bh) / 2;
    draw_box(by, bx, bh, bw, clean(d.title, false));
    for (int i = 0; i < (int)lines.size() && i < bh - 4; i++) put(by + 1 + i, bx + 2, lines[i], bw - 4, A_NORMAL);
    put(by + bh - 2, bx + 2, opts, bw - 4, A(P_WARN, A_BOLD));
  }
}

// ---------------------------------------------------------------------------
// input handling
// ---------------------------------------------------------------------------

void UI::process_ui_requests() {
  UiRequest r;
  while (c_.pop_ui_request(r)) {
    if (r.type == UiRequest::CLOSE_DIALOG) {
      dialogs_.erase(std::remove_if(dialogs_.begin(), dialogs_.end(),
                                    [&](const UiRequest &d) { return d.id == r.id && !r.id.empty(); }),
                     dialogs_.end());
    } else if (r.type == UiRequest::PAGER) {
      Pager p;
      p.title = clean(r.title, false);
      p.filename = r.filename;
      p.data = std::move(r.data);
      std::wstring w = util::to_wide(p.data);
      size_t a = 0;
      while (a <= w.size()) {
        size_t b = w.find(L'\n', a);
        if (b == std::wstring::npos) b = w.size();
        std::wstring line = w.substr(a, b - a);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        p.lines.push_back(clean_w(line, false));
        a = b + 1;
      }
      if (p.lines.size() > 1 && p.lines.back().empty()) p.lines.pop_back();
      pager_ = std::move(p);
    } else if (r.type == UiRequest::PROMPT) {
      prompt_ = std::move(r);
      prompt_input_.clear();
    } else {
      if (!r.id.empty())
        dialogs_.erase(std::remove_if(dialogs_.begin(), dialogs_.end(),
                                      [&](const UiRequest &d) { return d.id == r.id; }),
                       dialogs_.end());
      dialogs_.push_back(std::move(r));
      beep();
    }
  }
}

void UI::run() {
  bool redraw = true;
  std::string last_read_room;
  while (!quit_) {
    process_ui_requests();
    if (c_.bell.exchange(false)) beep();
    if (c_.dirty.exchange(false) || redraw) {
      draw();
      redraw = false;
      if (!current_.empty() && main_.scroll == 0) c_.mark_read(current_);
    }
    while (waitpid(-1, nullptr, WNOHANG) > 0) {}  // reap browsers/openers we started
    wint_t ch;
    int rc = get_wch(&ch);
    if (rc == ERR) {
      static int64_t last_clock = 0;
      if (util::now_ms() - last_clock > 10000) {
        last_clock = util::now_ms();
        redraw = true;  // keep the clock fresh
      }
      typing_tick(false);
      continue;
    }
    bool fkey = rc == KEY_CODE_YES;
    bool alt = false;
    if (!fkey && ch == 27) {
      nodelay(stdscr, TRUE);
      wint_t ch2;
      int rc2 = get_wch(&ch2);
      timeout(50);
      if (rc2 != ERR) {
        alt = true;
        ch = ch2;
        fkey = rc2 == KEY_CODE_YES;
      }
    }
    handle_key(ch, fkey, alt);
    redraw = true;
  }
}

void UI::focus_next(int dir) {
  std::vector<Focus> order = {F_INPUT};
  if (show_rooms_) order.push_back(F_ROOMS);
  order.push_back(thread_.empty() ? F_CHAT : F_THREAD);
  if (show_members_ && !current_.empty() && COLS >= 80) order.push_back(F_MEMBERS);
  auto it = std::find(order.begin(), order.end(), focus_);
  int i = it == order.end() ? 0 : (int)(it - order.begin());
  i = (i + dir + (int)order.size()) % (int)order.size();
  focus_ = order[i];
  main_.sel = thr_.sel = -1;
  if (focus_ == F_CHAT || focus_ == F_THREAD) {
    std::lock_guard<std::mutex> l(c_.mtx);
    const auto *tl = current_timeline();
    view().sel = tl && !tl->empty() ? (int)tl->size() - 1 : -1;
    view().scroll = 0;
  }
  if (focus_ == F_ROOMS)
    for (size_t k = 0; k < items_.size(); k++)
      if (items_[k].id == current_) room_sel_ = (int)k;
}

void UI::switch_room(const std::string &id) {
  if (id == current_) return;
  typing_tick(true);
  current_ = id;
  main_ = ChatView();
  close_thread();
  member_sel_ = member_scroll_ = 0;
  reply_to_.clear();
  edit_of_.clear();
  react_to_.clear();
  if (focus_ != F_INPUT && focus_ != F_ROOMS) focus_ = F_INPUT;
  if (id.empty()) return;
  Client *cl = &c_;
  bool invite = false;
  std::string name, inviter;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    auto it = c_.rooms.find(id);
    if (it != c_.rooms.end()) {
      invite = it->second.membership == "invite";
      name = it->second.display_name(c_.user_id);
      inviter = it->second.inviter;
    }
  }
  if (invite) {
    UiRequest d;
    d.type = UiRequest::DIALOG;
    d.id = "invite-" + id;
    d.title = "Invitation";
    d.lines = {inviter + " invited you to", "  " + name, "", "Join this room?"};
    d.options = {{'y', "Join"}, {'n', "Decline"}};
    d.on_choice = [cl, id](int k) {
      if (k == 'y') cl->command(id, "/accept");
      else if (k == 'n') cl->command(id, "/decline");
    };
    dialogs_.push_back(std::move(d));
    return;
  }
  cl->post([cl, id] { cl->ensure_members(id); });
}

void UI::switch_index(int idx) {
  std::string id;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    build_room_list();
    if (idx < 0 || idx >= (int)items_.size()) return;
    id = items_[idx].id;
  }
  switch_room(id);
}

void UI::next_room(int dir) {
  int cur = 0;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    build_room_list();
    for (size_t i = 0; i < items_.size(); i++)
      if (items_[i].id == current_) cur = (int)i;
  }
  int n = (int)items_.size();
  switch_index((cur + dir + n) % n);
}

void UI::next_active() {
  std::string target;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    build_room_list();
    for (auto &it : items_)  // highlights first
      if (it.id != current_ && it.highlights > 0) { target = it.id; break; }
    if (target.empty())
      for (auto &it : items_)
        if (it.id != current_ && (it.unread > 0 || it.invite)) { target = it.id; break; }
  }
  if (!target.empty()) switch_room(target);
}

std::string UI::selected_event_id() {
  int sel = view().sel;
  if (sel < 0) return "";
  std::lock_guard<std::mutex> l(c_.mtx);
  const auto *tl = current_timeline();
  if (!tl || sel >= (int)tl->size()) return "";
  return (*tl)[sel].event_id;
}

void UI::open_thread(const std::string &root) {
  if (current_.empty() || root.empty()) return;
  thread_ = root;
  thr_ = ChatView();
  focus_ = F_INPUT;
  main_.sel = -1;
  reply_to_.clear();
  edit_of_.clear();
  react_to_.clear();
  Client *cl = &c_;
  std::string id = current_;
  thr_.history_req = util::now_ms();
  cl->post([cl, id, root] { cl->load_thread(id, root); });
}

void UI::close_thread() {
  if (thread_.empty()) return;
  thread_.clear();
  thread_tl_.clear();
  thr_ = ChatView();
  if (focus_ == F_THREAD) focus_ = F_INPUT;
  reply_to_.clear();
  edit_of_.clear();
}

std::string UI::last_event_id(bool own) {
  std::lock_guard<std::mutex> l(c_.mtx);
  const auto *tl = current_timeline();
  if (!tl) return "";
  for (auto it = tl->rbegin(); it != tl->rend(); ++it) {
    if (it->event_id.empty() || it->redacted) continue;
    if (it->kind != TimelineEvent::MSG && it->kind != TimelineEvent::EMOTE && it->kind != TimelineEvent::NOTICE)
      continue;
    if (own && it->sender != c_.user_id) continue;
    return it->event_id;
  }
  return "";
}

void UI::typing_tick(bool submitted) {
  if (typing_room_.empty()) return;
  int64_t now = util::now_ms();
  if (submitted || input_.empty() || typing_room_ != current_ || now - typing_sent_ > 5000) {
    c_.set_typing(typing_room_, false);
    typing_room_.clear();
  }
}

void UI::handle_key(wint_t ch, bool fkey, bool alt) {
  if (show_help_) {
    show_help_ = false;
    return;
  }
  if (pager_ && dialogs_.empty()) {
    handle_pager_key(ch, fkey);
    return;
  }
  if (switcher_ || thread_list_ || !dialogs_.empty()) {
    handle_overlay_key(ch, fkey);
    return;
  }
  // global keys
  if (!fkey && !alt) {
    switch (ch) {
      case 17:  // Ctrl-Q
      case 3:   // Ctrl-C
        quit_ = true;
        return;
      case 12:  // Ctrl-L
        clearok(curscr, TRUE);
        return;
      case 14: next_room(1); return;    // Ctrl-N
      case 16: next_room(-1); return;   // Ctrl-P
      case 1: next_active(); return;    // Ctrl-A
      case 11:                          // Ctrl-K
        if (!prompt_) {
          switcher_ = true;
          sw_filter_.clear();
          sw_sel_ = 0;
        }
        return;
      case 9:  // Tab
        if (!prompt_) focus_next(1);
        return;
    }
  }
  if (alt && !fkey) {
    if (ch >= L'0' && ch <= L'9') {
      switch_index(ch == L'0' ? 10 : (int)(ch - L'0'));
      return;
    }
    if (ch == L'a' || ch == L'A') {
      next_active();
      return;
    }
    if (ch == L'k' || ch == L'K') {
      switcher_ = true;
      sw_filter_.clear();
      sw_sel_ = 0;
      return;
    }
  }
  if (fkey) {
    switch (ch) {
      case KEY_BTAB: if (!prompt_) focus_next(-1); return;
      case KEY_F(1): show_help_ = true; return;
      case KEY_F(2): show_rooms_ = !show_rooms_; if (focus_ == F_ROOMS) focus_ = F_INPUT; return;
      case KEY_F(3): show_members_ = !show_members_; if (focus_ == F_MEMBERS) focus_ = F_INPUT; return;
      case KEY_PPAGE: {
        ChatView &v = view();
        v.scroll = std::min(v.scroll + std::max(1, v.height - 2), v.max_scroll + v.height);
        v.sel = -1;
        return;
      }
      case KEY_NPAGE: {
        ChatView &v = view();
        v.scroll = std::max(0, v.scroll - std::max(1, v.height - 2));
        v.sel = -1;
        return;
      }
      case KEY_RESIZE: return;
    }
    if ((alt && ch == KEY_RIGHT) || ch == (wint_t)KEY_ALT_RIGHT) { next_room(1); return; }
    if ((alt && ch == KEY_LEFT) || ch == (wint_t)KEY_ALT_LEFT) { next_room(-1); return; }
  }
  if (alt && !fkey && ch == 27) {  // Esc Esc
    close_thread();
    focus_ = F_INPUT;
    return;
  }
  if (!fkey && !alt && ch == 27) {  // Esc
    if (prompt_) {
      prompt_.reset();
      prompt_input_.clear();
      return;
    }
    // Esc backs out one step: cancel reply/edit/react, leave a pane, then close the thread.
    if (focus_ == F_INPUT && reply_to_.empty() && edit_of_.empty() && react_to_.empty())
      close_thread();
    reply_to_.clear();
    edit_of_.clear();
    react_to_.clear();
    main_.sel = thr_.sel = -1;
    focus_ = F_INPUT;
    return;
  }

  if (prompt_ || focus_ == F_INPUT) {
    handle_input_key(ch, fkey, alt);
    return;
  }
  if (focus_ == F_ROOMS) {
    if (fkey && ch == KEY_UP) room_sel_--;
    else if (fkey && ch == KEY_DOWN) room_sel_++;
    else if (!fkey && ch == L'k') room_sel_--;
    else if (!fkey && ch == L'j') room_sel_++;
    else if (fkey && ch == KEY_HOME) room_sel_ = 0;
    else if (fkey && ch == KEY_END) room_sel_ = (int)items_.size() - 1;
    else if ((!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER)) {
      int idx = room_sel_;
      switch_index(idx);
      focus_ = F_INPUT;
    } else if (!fkey && iswprint(ch)) {
      focus_ = F_INPUT;
      handle_input_key(ch, fkey, alt);
    }
    room_sel_ = std::clamp(room_sel_, 0, std::max(0, (int)items_.size() - 1));
    return;
  }
  if (focus_ == F_MEMBERS) {
    if ((fkey && ch == KEY_UP) || (!fkey && ch == L'k')) member_sel_--;
    else if ((fkey && ch == KEY_DOWN) || (!fkey && ch == L'j')) member_sel_++;
    else if (member_sel_ >= 0 && member_sel_ < (int)members_.size()) {
      std::string uid = members_[member_sel_].user_id;
      if ((!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER)) c_.command(current_, "/whois " + uid);
      else if (!fkey && ch == L'q') c_.command(current_, "/msg " + uid);
      else if (!fkey && ch == L'v') c_.command(current_, "/verify " + uid);
    }
    member_sel_ = std::clamp(member_sel_, 0, std::max(0, (int)members_.size() - 1));
    return;
  }
  if (focus_ == F_CHAT || focus_ == F_THREAD) chat_action(fkey ? (wint_t)(0x100000 + ch) : ch);
}

void UI::chat_action(wint_t ch) {
  const wint_t K = 0x100000;
  ChatView &v = view();
  int &sel = v.sel;
  int n;
  bool own = false;
  TimelineEvent ev;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    const auto *tl = current_timeline();
    n = tl ? (int)tl->size() : 0;
    if (tl && sel >= 0 && sel < n) {
      ev = (*tl)[sel];
      own = ev.sender == c_.user_id;
    }
  }
  const std::string &eid = ev.event_id;
  if (ch == K + KEY_UP || ch == L'k') { sel = std::max(0, sel - 1); return; }
  if (ch == K + KEY_DOWN || ch == L'j') {
    sel = std::min(n - 1, sel + 1);
    return;
  }
  if (ch == K + KEY_HOME || ch == L'g') { sel = 0; v.scroll = v.max_scroll; return; }
  if (ch == K + KEY_END || ch == L'G') { sel = n - 1; v.scroll = 0; return; }
  if (ch == L'T' && !current_.empty()) {
    c_.list_threads(current_);
    thread_list_ = true;
    tl_sel_ = 0;
    return;
  }
  if (ch == L'o' && (!ev.links.empty() || !ev.media.is_null())) {
    open_event(ev, 0);
    return;
  }
  if (eid.empty() || current_.empty()) {
    if (iswprint(ch) && ch < K) {
      focus_ = F_INPUT;
      handle_input_key(ch, false, false);
    }
    return;
  }
  if (ch == L'r' || ch == 13 || ch == 10 || ch == K + KEY_ENTER) {
    reply_to_ = eid;
    std::lock_guard<std::mutex> l(c_.mtx);
    reply_label_ = c_.rooms[current_].member_name(ev.sender);
    focus_ = F_INPUT;
    sel = -1;
  } else if (ch == L't') {
    if (focus_ == F_CHAT && ev.thread_root.empty() && ev.kind != TimelineEvent::STATE) open_thread(eid);
  } else if (ch == L'e') {
    if (!own) return;
    edit_of_ = eid;
    input_ = util::to_wide(ev.body);
    cur_ = input_.size();
    focus_ = F_INPUT;
    sel = -1;
  } else if (ch == L'+') {
    react_to_ = eid;
    focus_ = F_INPUT;
    sel = -1;
  } else if (ch == L'd') {
    UiRequest d;
    d.type = UiRequest::DIALOG;
    d.title = "Delete message?";
    d.lines = {util::to_utf8(truncate(clean(ev.body, false), 60))};
    d.options = {{'y', "Delete"}, {'n', "Cancel"}};
    Client *cl = &c_;
    std::string room = current_, target = eid;
    d.on_choice = [cl, room, target](int k) {
      if (k == 'y') cl->redact(room, target);
    };
    dialogs_.push_back(std::move(d));
  } else if (ch == L'i') {
    c_.info(current_, "Event " + ev.event_id + " from " + ev.sender + " at " +
                          util::fmt_time(ev.ts, "%Y-%m-%d %H:%M:%S") + (ev.encrypted ? ", encrypted" : ", not encrypted") +
                          (ev.trust.empty() ? "" : ", warning: " + ev.trust) +
                          (ev.session_id.empty() ? "" : ", session " + ev.session_id) +
                          (ev.thread_root.empty() ? "" : ", in thread " + ev.thread_root));
  } else if (iswprint(ch) && ch < K) {
    focus_ = F_INPUT;
    sel = -1;
    handle_input_key(ch, false, false);
  }
}

void UI::handle_overlay_key(wint_t ch, bool fkey) {
  if (thread_list_ && dialogs_.empty()) {
    bool enter = (!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER);
    if (!fkey && (ch == 27 || ch == L'q')) thread_list_ = false;
    else if ((fkey && ch == KEY_UP) || (!fkey && ch == L'k')) tl_sel_--;
    else if ((fkey && ch == KEY_DOWN) || (!fkey && ch == L'j')) tl_sel_++;
    else if (enter) {
      std::string root;
      {
        std::lock_guard<std::mutex> l(c_.mtx);
        auto roots = thread_list();
        if (tl_sel_ >= 0 && tl_sel_ < (int)roots.size()) root = roots[tl_sel_];
      }
      thread_list_ = false;
      open_thread(root);
    }
    return;
  }
  if (switcher_) {
    if (!fkey && ch == 27) { switcher_ = false; return; }
    if (fkey && ch == KEY_UP) { sw_sel_--; return; }
    if (fkey && ch == KEY_DOWN) { sw_sel_++; return; }
    if ((!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER)) {
      std::string target;
      {
        std::lock_guard<std::mutex> l(c_.mtx);
        build_room_list();
        std::vector<int> matches;
        for (size_t i = 0; i < items_.size(); i++)
          if (sw_filter_.empty() || util::icontains(items_[i].name, util::to_utf8(sw_filter_)) ||
              util::icontains(items_[i].id, util::to_utf8(sw_filter_)))
            matches.push_back((int)i);
        if (sw_sel_ >= 0 && sw_sel_ < (int)matches.size()) target = items_[matches[sw_sel_]].id;
        else { switcher_ = false; return; }
      }
      switcher_ = false;
      switch_room(target);
      return;
    }
    if ((fkey && ch == KEY_BACKSPACE) || (!fkey && (ch == 127 || ch == 8))) {
      if (!sw_filter_.empty()) sw_filter_.pop_back();
      sw_sel_ = 0;
      return;
    }
    if (!fkey && iswprint(ch)) {
      sw_filter_ += (wchar_t)ch;
      sw_sel_ = 0;
    }
    return;
  }
  UiRequest d = std::move(dialogs_.front());
  dialogs_.pop_front();
  if (!fkey && ch == 27) return;  // dismissed
  int key = (!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER) ? '\n' : (fkey ? -1 : (int)towlower(ch));
  for (auto &[k, label] : d.options)
    if (k == key) {
      if (d.on_choice) d.on_choice(k);
      return;
    }
  dialogs_.push_front(std::move(d));  // not a valid key: keep open
}

// ---------------------------------------------------------------------------
// links, attachments and the text viewer
// ---------------------------------------------------------------------------

namespace {

std::string url_decode(const std::string &s) {
  std::string out;
  for (size_t i = 0; i < s.size(); i++) {
    if (s[i] == '%' && i + 2 < s.size() && isxdigit((unsigned char)s[i + 1]) &&
        isxdigit((unsigned char)s[i + 2])) {
      out += (char)std::stoi(s.substr(i + 1, 2), nullptr, 16);
      i += 2;
    } else {
      out += s[i];
    }
  }
  return out;
}

// Attachments we hand to the desktop's default application. Anything else (scripts,
// .desktop launchers, documents with macros, …) is only saved.
bool safe_to_open(const std::string &path) {
  static const char *ok[] = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".avif",
                             ".mp4", ".webm", ".mkv", ".mov", ".ogg", ".ogv", ".mp3",
                             ".m4a", ".opus", ".flac", ".wav", ".pdf"};
  std::string l = util::lower(path);
  for (auto *e : ok)
    if (l.size() > strlen(e) && l.compare(l.size() - strlen(e), strlen(e), e) == 0) return true;
  return false;
}

}  // namespace

void UI::open_event(const TimelineEvent &e, int link_no) {
  if (link_no > 0) {
    if (link_no <= (int)e.links.size()) open_link(e.links[link_no - 1]);
    else c_.error(current_, "This message has no link " + std::to_string(link_no));
    return;
  }
  if (!e.media.is_null()) {
    std::string name = e.media.value("filename", "");
    if (name.empty() && e.media.contains("body") && e.media["body"].is_string()) name = e.media["body"];
    open_media(e.media, name);
    return;
  }
  if (e.links.size() == 1) {
    open_link(e.links[0]);
    return;
  }
  if (e.links.empty()) return;
  UiRequest d;
  d.type = UiRequest::DIALOG;
  d.title = "Open link";
  std::vector<std::string> links(e.links.begin(), e.links.begin() + std::min<size_t>(9, e.links.size()));
  for (size_t i = 0; i < links.size(); i++) {
    d.lines.push_back(std::to_string(i + 1) + "  " + links[i]);
    d.options.push_back({'1' + (int)i, std::to_string(i + 1)});
  }
  d.on_choice = [this, links](int k) { open_link(links[k - '1']); };
  dialogs_.push_back(std::move(d));
}

void UI::open_link(const std::string &url) {
  if (!util::starts_with(url, "https://") && !util::starts_with(url, "http://")) {
    c_.error(current_, "Not opening " + url + ": only http(s) links are supported");
    return;
  }
  // matrix.to permalinks: rooms open here, users show /whois.
  const std::string mt = "https://matrix.to/#/";
  if (util::starts_with(url, mt)) {
    std::string path = url.substr(mt.size());
    path = path.substr(0, path.find('?'));
    std::string id = url_decode(path.substr(0, path.find('/')));
    if (util::starts_with(id, "@")) {
      c_.command(current_, "/whois " + id);
      return;
    }
    if (util::starts_with(id, "#") || util::starts_with(id, "!")) {
      std::string target;
      {
        std::lock_guard<std::mutex> l(c_.mtx);
        for (auto &[rid, r] : c_.rooms)
          if (rid == id || (!r.canonical_alias.empty() && r.canonical_alias == id)) target = rid;
      }
      if (!target.empty()) {
        switch_room(target);
        return;
      }
      UiRequest d;
      d.type = UiRequest::DIALOG;
      d.title = "Join room?";
      d.lines = {"You are not in " + id + ".", "", "Join it?"};
      d.options = {{'y', "Join"}, {'n', "Cancel"}};
      Client *cl = &c_;
      d.on_choice = [cl, id](int k) {
        if (k == 'y') cl->join(id);
      };
      dialogs_.push_back(std::move(d));
      return;
    }
  }
  if (util::graphical()) {
    if (util::spawn(util::opener(url), true) < 0)
      c_.error(current_, "Cannot start " + util::opener(url)[0] + ": " + strerror(errno));
    return;
  }
  // No display (console, SSH): use $BROWSER as a terminal browser, else show the URL.
  const char *b = getenv("BROWSER");
  if (b && *b) {
    std::string first = b;
    first = first.substr(0, first.find(':'));
    std::vector<std::string> argv = util::split_ws(first);
    bool placed = false;
    for (auto &a : argv)
      if (a.find("%s") != std::string::npos) {
        a.replace(a.find("%s"), 2, url);
        placed = true;
      }
    if (!placed) argv.push_back(url);
    if (run_foreground(argv)) return;
    c_.error(current_, "Cannot start " + argv[0] + ": " + strerror(errno));
  }
  const char *term = getenv("TERM");
  bool osc52 = !(term && util::starts_with(term, "linux"));
  if (osc52) {  // copy to the clipboard of terminals that support it (works over SSH)
    std::string seq = "\033]52;c;" + util::b64_encode(url, true) + "\a";
    fwrite(seq.data(), 1, seq.size(), stdout);
    fflush(stdout);
  }
  UiRequest d;
  d.type = UiRequest::DIALOG;
  d.title = "Link";
  int cw = std::max(20, std::min(100, COLS - 8));
  for (size_t i = 0; i < url.size(); i += cw) d.lines.push_back(url.substr(i, cw));
  d.lines.push_back("");
  d.lines.push_back("No graphical display and $BROWSER is not set.");
  if (osc52) d.lines.push_back("The link was copied to the terminal clipboard (if supported).");
  dialogs_.push_back(std::move(d));
}

void UI::open_media(const json &content, const std::string &name) {
  Client *cl = &c_;
  std::string room = current_;
  c_.info(room, "Downloading " + (name.empty() ? std::string("attachment") : name) + "…");
  cl->post_media([cl, room, content, name] {
    std::string data = cl->download(content);
    std::string mime = jobj(content, "info").value("mimetype", "");
    std::string mt = content.value("msgtype", "");
    bool text = mt == "m.file" && !util::starts_with(mime, "image/") && !util::starts_with(mime, "video/") &&
                !util::starts_with(mime, "audio/") && util::looks_like_text(data);
    if (text && data.size() <= 20 * 1024 * 1024) {
      UiRequest r;
      r.type = UiRequest::PAGER;
      r.title = name.empty() ? "attachment" : name;
      r.filename = name;
      r.data = std::move(data);
      cl->ui_request(std::move(r));
      return;
    }
    std::string path = util::save_file(util::download_dir(), name, data);
    if (util::graphical() && safe_to_open(path) && util::spawn(util::opener(path), true) > 0)
      cl->info(room, "Saved to " + path + " and opened it");
    else
      cl->info(room, "Saved to " + path);
  });
}

bool UI::run_foreground(const std::vector<std::string> &argv) {
  def_prog_mode();
  endwin();
  int pid = util::spawn(argv, false);
  int err = errno;
  if (pid > 0)
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
  reset_prog_mode();
  clearok(curscr, TRUE);
  refresh();
  errno = err;
  return pid > 0;
}

void UI::pager_layout(int width) {
  Pager &p = *pager_;
  if (p.rows_width == width) return;
  int anchor = p.rows.empty() ? 0 : (int)p.rows[std::clamp(p.top, 0, (int)p.rows.size() - 1)][0];
  p.rows.clear();
  for (size_t i = 0; i < p.lines.size(); i++) {
    if (!p.wrap || p.lines[i].empty()) {
      p.rows.push_back({i, 0, p.lines[i].size()});
      continue;
    }
    for (auto &[a, n] : wrap_ranges(p.lines[i], width)) p.rows.push_back({i, a, n});
  }
  p.rows_width = width;
  p.top = 0;
  while (p.top + 1 < (int)p.rows.size() && (int)p.rows[p.top][0] < anchor) p.top++;
}

void UI::draw_pager() {
  Pager &p = *pager_;
  int W = COLS, H = LINES;
  int cw = W - 4, ch = H - 3;
  pager_layout(cw);
  p.top = std::clamp(p.top, 0, std::max(0, (int)p.rows.size() - ch));
  draw_box(0, 0, H, W, p.title);
  std::wstring needle;
  for (wchar_t c : p.search) needle += towlower(c);
  for (int i = 0; i < ch && p.top + i < (int)p.rows.size(); i++) {
    auto [li, a, n] = p.rows[p.top + i];
    const std::wstring &line = p.lines[li];
    size_t from = p.wrap ? a : std::min(line.size(), (size_t)p.left);
    std::wstring seg = line.substr(from, p.wrap ? n : std::wstring::npos);
    put(1 + i, 2, seg, cw, A_NORMAL);
    if (needle.empty()) continue;
    std::wstring low;
    for (wchar_t c : seg) low += towlower(c);
    for (size_t k = 0; (k = low.find(needle, k)) != std::wstring::npos; k += needle.size()) {
      int x = swidth(seg, 0, k);
      if (x < cw) put(1 + i, 2 + x, seg.substr(k, needle.size()), cw - x, A(P_HL, A_BOLD));
    }
  }
  std::wstring foot;
  if (p.searching) foot = L"/" + p.search;
  else if (!p.status.empty()) foot = p.status;
  else {
    int last = std::min((int)p.rows.size(), p.top + ch);
    int l0 = p.rows.empty() ? 0 : (int)p.rows[p.top][0] + 1;
    int l1 = p.rows.empty() ? 0 : (int)p.rows[std::max(0, last - 1)][0] + 1;
    foot = L"lines " + std::to_wstring(l0) + L"-" + std::to_wstring(l1) + L" of " +
           std::to_wstring(p.lines.size()) +
           L"   ↑↓ PgUp/PgDn g/G  / search  n/N next/prev  w wrap  s save  q close";
  }
  put(H - 2, 2, std::wstring(cw, L' '), cw, A_NORMAL);
  put(H - 2, 2, foot, cw, p.searching ? A(P_WARN, A_BOLD) : A(P_STATE, A_DIM));
  curs_set(p.searching ? 1 : 0);
  if (p.searching) move(H - 2, 2 + std::min(cw - 1, swidth(foot)));
}

void UI::handle_pager_key(wint_t ch, bool fkey) {
  Pager &p = *pager_;
  int page = std::max(1, LINES - 4);
  bool enter = (!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER);
  auto find = [&](int dir) {
    if (p.search.empty() || p.rows.empty()) return;
    std::wstring needle;
    for (wchar_t c : p.search) needle += towlower(c);
    int n = (int)p.lines.size(), cur = (int)p.rows[std::clamp(p.top, 0, (int)p.rows.size() - 1)][0];
    for (int k = 1; k <= n; k++) {
      int li = ((cur + dir * k) % n + n) % n;
      std::wstring low;
      for (wchar_t c : p.lines[li]) low += towlower(c);
      if (low.find(needle) == std::wstring::npos) continue;
      for (size_t r = 0; r < p.rows.size(); r++)
        if ((int)p.rows[r][0] == li) {
          p.top = (int)r;
          break;
        }
      p.status = (dir > 0 ? li < cur : li > cur) ? L"search wrapped" : L"";
      return;
    }
    p.status = L"not found: " + p.search;
  };
  if (p.searching) {
    if (!fkey && ch == 27) p.searching = false;
    else if (enter) {
      p.searching = false;
      find(1);
    } else if ((fkey && ch == KEY_BACKSPACE) || (!fkey && (ch == 127 || ch == 8))) {
      if (!p.search.empty()) p.search.pop_back();
    } else if (!fkey && iswprint(ch)) {
      p.search += (wchar_t)ch;
    }
    return;
  }
  p.status.clear();
  if (!fkey) {
    switch (ch) {
      case 27: case L'q': pager_.reset(); return;
      case L'j': p.top++; return;
      case L'k': p.top--; return;
      case L' ': case L'f': case 6: p.top += page; return;
      case L'b': case 2: p.top -= page; return;
      case L'g': p.top = 0; return;
      case L'G': p.top = (int)p.rows.size(); return;
      case L'h': p.left = std::max(0, p.left - 8); return;
      case L'l': p.left += 8; return;
      case L'n': find(1); return;
      case L'N': find(-1); return;
      case L'/':
        p.searching = true;
        p.search.clear();
        return;
      case L'w':
        p.wrap = !p.wrap;
        p.left = 0;
        p.rows_width = -1;  // re-layout on the next draw, keeping the top line
        return;
      case L's':
        try {
          p.status = L"Saved to " + util::to_wide(util::save_file(util::download_dir(),
                                                                   p.filename.empty() ? "download.txt" : p.filename, p.data));
        } catch (const std::exception &e) {
          p.status = util::to_wide(e.what());
        }
        return;
    }
    return;
  }
  switch (ch) {
    case KEY_DOWN: p.top++; return;
    case KEY_UP: p.top--; return;
    case KEY_NPAGE: p.top += page; return;
    case KEY_PPAGE: p.top -= page; return;
    case KEY_HOME: p.top = 0; return;
    case KEY_END: p.top = (int)p.rows.size(); return;
    case KEY_LEFT: p.left = std::max(0, p.left - 8); return;
    case KEY_RIGHT: p.left += 8; return;
  }
}

void UI::draw_thread_list() {
  int W = COLS, H = LINES;
  auto roots = thread_list();
  Room &room = c_.rooms[current_];
  int bw = std::min(W - 4, 90), bh = std::min(H - 4, std::max(6, (int)roots.size() + 4));
  int bx = (W - bw) / 2, by = (H - bh) / 2;
  draw_box(by, bx, bh, bw, L"Threads in " + clean(room.display_name(c_.user_id), false));
  tl_sel_ = std::clamp(tl_sel_, 0, std::max(0, (int)roots.size() - 1));
  int lh = bh - 4, top = std::max(0, tl_sel_ - lh + 1);
  if (roots.empty()) put(by + 1, bx + 2, L"No threads found (yet).", bw - 4, A(P_STATE, A_DIM));
  for (int i = 0; i < lh && top + i < (int)roots.size(); i++) {
    const std::string &rid = roots[top + i];
    const Thread &t = room.threads[rid];
    const TimelineEvent *root = nullptr;
    for (auto e = room.timeline.rbegin(); e != room.timeline.rend() && !root; ++e)
      if (e->event_id == rid) root = &*e;
    if (!root && t.have_root) root = &t.root;
    std::wstring right = L"  " + std::to_wstring(t.replies()) + L" · " +
                         util::to_wide(util::fmt_time(t.latest_ts, "%d.%m. %H:%M"));
    std::wstring label = root ? clean(room.member_name(root->sender), false) + L": " + clean(root->body, false)
                              : L"(message not loaded)";
    bool s = top + i == tl_sel_;
    unsigned a = s ? A_REVERSE : A_NORMAL;
    int rw = swidth(right);
    put(by + 1 + i, bx + 2, std::wstring(bw - 4, L' '), bw - 4, a);
    put(by + 1 + i, bx + 2, truncate(label, bw - 4 - rw), bw - 4 - rw, a);
    put(by + 1 + i, bx + bw - 2 - rw, right, rw, a | A(P_STATE));
  }
  put(by + bh - 2, bx + 2, L"↑↓ select   Enter open   Esc close", bw - 4, A(P_WARN, A_BOLD));
}

void UI::complete() {
  std::wstring &buf = input_;
  if (!comp_active_) {
    size_t start = cur_;
    while (start > 0 && buf[start - 1] != L' ') start--;
    std::wstring word = buf.substr(start, cur_ - start);
    comp_matches_.clear();
    std::string w = util::lower(util::to_utf8(word));
    if (start == 0 && !word.empty() && word[0] == L'/') {
      for (auto *c : CMD_NAMES)
        if (util::starts_with(c, w.substr(1))) comp_matches_.push_back(L"/" + util::to_wide(c) + L" ");
    } else {
      std::lock_guard<std::mutex> l(c_.mtx);
      auto it = c_.rooms.find(current_);
      if (it != c_.rooms.end()) {
        std::vector<std::pair<std::string, std::string>> cands;
        for (auto &[uid, m] : it->second.members) {
          if (uid == c_.user_id) continue;
          std::string name = m.name.empty() ? util::localpart(uid) : m.name;
          if (util::starts_with(util::lower(name), w) || util::starts_with(util::lower(uid), w) ||
              util::starts_with(util::lower(util::localpart(uid)), w))
            cands.push_back({name, uid});
        }
        std::sort(cands.begin(), cands.end());
        bool at_start = start == 0;
        for (auto &[name, uid] : cands) {
          std::string label = w.size() && w[0] == '@' ? uid : name;
          comp_matches_.push_back(util::to_wide(label) + (at_start ? L": " : L" "));
        }
      }
    }
    if (comp_matches_.empty()) return;
    comp_start_ = start;
    comp_len_ = cur_ - start;
    comp_idx_ = 0;
    comp_active_ = true;
  } else {
    comp_idx_ = (comp_idx_ + 1) % comp_matches_.size();
  }
  const std::wstring &m = comp_matches_[comp_idx_];
  buf.replace(comp_start_, comp_len_, m);
  comp_len_ = m.size();
  cur_ = comp_start_ + comp_len_;
}

void UI::handle_input_key(wint_t ch, bool fkey, bool alt) {
  std::wstring &buf = prompt_ ? prompt_input_ : input_;
  size_t dummy = prompt_input_.size();
  size_t &cur = prompt_ ? dummy : cur_;
  bool completion_key = !fkey && (ch == 20 || ch == 0);
  if (!completion_key) comp_active_ = false;

  if (completion_key) {
    if (!prompt_) complete();
    return;
  }
  if ((!fkey && (ch == 13 || ch == 10)) || (fkey && ch == KEY_ENTER)) {
    if (alt && !prompt_) {
      buf.insert(cur, 1, L'\n');
      cur++;
      return;
    }
    if (prompt_) {
      UiRequest p = std::move(*prompt_);
      prompt_.reset();
      std::string v = util::to_utf8(prompt_input_);
      // wipe the secret from memory as well as we can
      std::fill(prompt_input_.begin(), prompt_input_.end(), L'\0');
      prompt_input_.clear();
      if (p.on_submit) p.on_submit(v);
      std::fill(v.begin(), v.end(), '\0');
      return;
    }
    submit();
    return;
  }
  if (fkey) {
    switch (ch) {
      case KEY_LEFT: if (cur > 0) cur--; return;
      case KEY_RIGHT: if (cur < buf.size()) cur++; return;
      case KEY_HOME: cur = 0; return;
      case KEY_END: cur = buf.size(); return;
      case KEY_BACKSPACE:
        if (cur > 0) buf.erase(--cur, 1);
        return;
      case KEY_DC:
        if (cur < buf.size()) buf.erase(cur, 1);
        return;
      case KEY_UP:
        if (prompt_ || history_.empty()) return;
        if (hist_pos_ < 0) {
          saved_input_ = input_;
          hist_pos_ = (int)history_.size();
        }
        if (hist_pos_ > 0) {
          hist_pos_--;
          input_ = history_[hist_pos_];
          cur_ = input_.size();
        }
        return;
      case KEY_DOWN:
        if (prompt_ || hist_pos_ < 0) return;
        hist_pos_++;
        if (hist_pos_ >= (int)history_.size()) {
          hist_pos_ = -1;
          input_ = saved_input_;
        } else {
          input_ = history_[hist_pos_];
        }
        cur_ = input_.size();
        return;
    }
    return;
  }
  if (alt) {
    if (ch == L'b') {  // word left
      while (cur > 0 && buf[cur - 1] == L' ') cur--;
      while (cur > 0 && buf[cur - 1] != L' ') cur--;
    } else if (ch == L'f') {
      while (cur < buf.size() && buf[cur] == L' ') cur++;
      while (cur < buf.size() && buf[cur] != L' ') cur++;
    } else if (ch == 127 || ch == 8) {
      size_t s = cur;
      while (s > 0 && buf[s - 1] == L' ') s--;
      while (s > 0 && buf[s - 1] != L' ') s--;
      buf.erase(s, cur - s);
      cur = s;
    }
    return;
  }
  switch (ch) {
    case 127:
    case 8:
      if (cur > 0) buf.erase(--cur, 1);
      return;
    case 21:  // Ctrl-U
      buf.clear();
      cur = 0;
      return;
    case 23: {  // Ctrl-W
      size_t s = cur;
      while (s > 0 && buf[s - 1] == L' ') s--;
      while (s > 0 && buf[s - 1] != L' ') s--;
      buf.erase(s, cur - s);
      cur = s;
      return;
    }
    case 5: cur = buf.size(); return;  // Ctrl-E
    case 2: if (cur > 0) cur--; return;  // Ctrl-B
    case 6: if (cur < buf.size()) cur++; return;  // Ctrl-F
    case 4: if (cur < buf.size()) buf.erase(cur, 1); return;  // Ctrl-D
    case 18:  // Ctrl-R: reply to the last message
      if (!prompt_) {
        std::string eid = last_event_id(false);
        if (!eid.empty()) {
          reply_to_ = eid;
          std::lock_guard<std::mutex> l(c_.mtx);
          const auto *tl = current_timeline();
          for (auto it = tl->rbegin(); it != tl->rend(); ++it)
            if (it->event_id == eid) reply_label_ = c_.rooms[current_].member_name(it->sender);
        }
      }
      return;
  }
  if (iswprint(ch) || ch >= 0x80) {
    buf.insert(cur, 1, (wchar_t)ch);
    cur++;
    if (!prompt_ && !current_.empty() && (input_.empty() || input_[0] != L'/')) {
      int64_t now = util::now_ms();
      if (now - typing_sent_ > 4000) {
        typing_sent_ = now;
        typing_room_ = current_;
        c_.set_typing(current_, true);
      }
    }
  }
}

bool UI::ui_command(const std::string &line) {
  auto parts = util::split_ws(line, 2);
  std::string cmd = util::lower(parts[0].substr(1));
  std::string arg = parts.size() > 1 ? parts[1] : "";
  if (cmd == "quit" || cmd == "exit" || cmd == "q") {
    quit_ = true;
    return true;
  }
  if (cmd == "clear") {
    std::lock_guard<std::mutex> l(c_.mtx);
    if (current_.empty()) c_.status_log.clear();
    else {
      // keep events (for dedup) but drop local info lines and hide older history
      auto &r = c_.rooms[current_];
      r.timeline.clear();
      r.history_end = true;
    }
    return true;
  }
  if (cmd == "goto" || cmd == "g") {
    if (arg.empty()) return true;
    if (std::all_of(arg.begin(), arg.end(), ::isdigit)) {
      switch_index(atoi(arg.c_str()));
      return true;
    }
    std::string target;
    {
      std::lock_guard<std::mutex> l(c_.mtx);
      build_room_list();
      for (auto &it : items_)
        if (util::icontains(it.name, arg) || it.id == arg) {
          target = it.id;
          break;
        }
    }
    if (!target.empty()) switch_room(target);
    else c_.error(current_, "No room matching " + arg);
    return true;
  }
  if (cmd == "thread") {
    if (current_.empty()) return true;
    if (arg == "close" || (arg.empty() && !thread_.empty())) {
      close_thread();
      return true;
    }
    std::string root = arg.empty() ? selected_event_id() : arg;
    if (root.empty()) root = last_event_id(false);
    if (!root.empty()) open_thread(root);
    return true;
  }
  if (cmd == "threads") {
    if (current_.empty()) {
      c_.error("", "/threads: switch to a room first");
      return true;
    }
    c_.list_threads(current_);
    thread_list_ = true;
    tl_sel_ = 0;
    return true;
  }
  if (cmd == "open") {
    if (util::starts_with(arg, "http://") || util::starts_with(arg, "https://")) {
      open_link(arg);
      return true;
    }
    int no = arg.empty() ? 0 : atoi(arg.c_str());
    // the selected message, else the newest one with a link or attachment
    std::optional<TimelineEvent> ev;
    {
      std::lock_guard<std::mutex> l(c_.mtx);
      const auto *tl = current_timeline();
      int sel = view().sel;
      if (tl && sel >= 0 && sel < (int)tl->size()) ev = (*tl)[sel];
      else if (tl)
        for (auto it = tl->rbegin(); it != tl->rend() && !ev; ++it)
          if (!it->links.empty() || !it->media.is_null()) ev = *it;
    }
    if (!ev || (ev->links.empty() && ev->media.is_null())) c_.error(current_, "No link or attachment to open");
    else open_event(*ev, no);
    return true;
  }
  if (cmd == "sort") {
    sort_by_name_ = arg == "name";
    c_.store.set("ui_sort", sort_by_name_ ? "name" : "activity");
    return true;
  }
  if (cmd == "reply" || cmd == "edit") {
    if (current_.empty() || arg.empty()) {
      c_.error(current_, "/" + cmd + " <text>");
      return true;
    }
    std::string target = selected_event_id();
    if (target.empty()) target = cmd == "edit" ? last_event_id(true) : (reply_to_.empty() ? last_event_id(false) : reply_to_);
    if (target.empty()) {
      c_.error(current_, "Nothing to " + cmd);
      return true;
    }
    if (cmd == "reply") c_.send_message(current_, arg, "m.text", target);
    else c_.send_message(current_, arg, "m.text", "", target);
    return true;
  }
  if (cmd == "react") {
    if (current_.empty() || arg.empty()) {
      c_.error(current_, "/react <emoji>");
      return true;
    }
    std::string target = react_to_.empty() ? selected_event_id() : react_to_;
    if (target.empty()) target = last_event_id(false);
    react_to_.clear();
    if (!target.empty()) c_.send_reaction(current_, target, arg);
    return true;
  }
  if (cmd == "redact" || cmd == "delete") {
    if (current_.empty()) return true;
    std::string target = selected_event_id();
    if (target.empty()) target = last_event_id(true);
    if (target.empty()) c_.error(current_, "Nothing to delete");
    else c_.redact(current_, target, arg);
    return true;
  }
  return false;
}

void UI::submit() {
  std::string text = util::to_utf8(input_);
  typing_tick(true);
  if (util::trim(text).empty()) return;
  history_.push_back(input_);
  if (history_.size() > 200) history_.erase(history_.begin());
  hist_pos_ = -1;
  input_.clear();
  cur_ = 0;
  view().scroll = 0;
  if (!react_to_.empty() && text[0] != '/') {
    c_.send_reaction(current_, react_to_, util::trim(text));
    react_to_.clear();
    return;
  }
  if (text[0] == '/' && !util::starts_with(text, "//")) {
    if (!ui_command(text)) c_.command(current_, text);
    return;
  }
  if (util::starts_with(text, "//")) text = text.substr(1);
  if (current_.empty()) {
    c_.error("", "This is the status buffer. Switch to a room (Ctrl-N, Ctrl-K) or /join one.");
    return;
  }
  bool invited;
  {
    std::lock_guard<std::mutex> l(c_.mtx);
    invited = c_.rooms[current_].membership == "invite";
  }
  if (invited) {
    c_.error(current_, "You are invited to this room: /accept or /decline");
    return;
  }
  if (!edit_of_.empty()) c_.send_message(current_, text, "m.text", "", edit_of_);
  else c_.send_message(current_, text, "m.text", reply_to_, "", thread_);
  reply_to_.clear();
  edit_of_.clear();
}
