// ncurses user interface (IRC style).
#pragma once

#include <array>
#include <deque>
#include <optional>
#include <string>
#include <vector>

#include "client.h"

class UI {
 public:
  explicit UI(Client &c);
  ~UI();
  void run();

 private:
  enum Focus { F_INPUT, F_ROOMS, F_CHAT, F_THREAD, F_MEMBERS };
  // Scroll and selection state of a chat pane (the room or the open thread).
  struct ChatView {
    int scroll = 0;       // lines from bottom
    int max_scroll = 0;
    int sel = -1;         // selected timeline index while the pane has focus
    int height = 10;
    int64_t history_req = 0;
  };
  // Full-screen text viewer for downloaded text files.
  struct Pager {
    std::wstring title;
    std::string data, filename;
    std::vector<std::wstring> lines;
    std::vector<std::array<size_t, 3>> rows;  // line, start, length (for the current width)
    int rows_width = -1;
    bool wrap = true;
    int top = 0, left = 0;
    bool searching = false;
    std::wstring search, status;
  };
  struct RoomItem {
    std::string id, name;
    int unread = 0, highlights = 0;
    bool invite = false, direct = false, encrypted = false;
  };
  struct MemberItem {
    std::string user_id, name;
    int power = 0;
    bool invited = false;
  };
  struct Span {
    size_t start, len;
    int pair;
    unsigned attr;
  };
  struct Line {
    std::wstring prefix_text;
    std::vector<Span> prefix;  // spans into prefix_text
    std::wstring text;
    std::vector<Span> spans;   // spans into text
    int ev = -1;
  };

  // drawing
  void init_colors();
  unsigned A(int pair, unsigned extra = 0) const;
  int nick_pair(const std::string &user) const;
  void draw();
  void draw_title(int w);
  void draw_rooms(int x, int y, int w, int h);
  void draw_chat(int x, int y, int w, int h, bool thread);
  void draw_pager();
  void draw_thread_list();
  void draw_members(int x, int y, int w, int h);
  void draw_status(int y, int w);
  void draw_input(int y, int w);
  void draw_overlay();
  void draw_box(int y, int x, int h, int w, const std::wstring &title);
  int put(int y, int x, const std::wstring &s, int maxw, unsigned attr);
  void put_line(int y, int x, int w, const Line &l, bool selected);
  std::vector<Line> format_event(const Room *room, const TimelineEvent &e, int idx, int width,
                                 const std::deque<TimelineEvent> &tl, bool in_thread);

  // state helpers (call with c_.mtx held)
  void build_room_list();
  void build_member_list();
  const std::deque<TimelineEvent> *current_timeline();
  const std::deque<TimelineEvent> *timeline_for(bool thread);
  std::vector<std::string> thread_list();  // roots of the current room's threads, newest first

  // input
  void handle_key(wint_t ch, bool fkey, bool alt);
  void handle_input_key(wint_t ch, bool fkey, bool alt);
  void handle_overlay_key(wint_t ch, bool fkey);
  void submit();
  bool ui_command(const std::string &line);
  void complete();
  void switch_room(const std::string &id);
  void switch_index(int idx);
  void next_room(int dir);
  void next_active();
  void focus_next(int dir);
  void typing_tick(bool submitted);
  std::string selected_event_id();
  std::string last_event_id(bool own);
  void chat_action(wint_t ch);
  void process_ui_requests();
  // threads
  bool in_thread() const { return !thread_.empty() && focus_ != F_CHAT; }
  ChatView &view() { return in_thread() ? thr_ : main_; }
  void open_thread(const std::string &root);
  void close_thread();
  // links and attachments
  void open_event(const TimelineEvent &e, int link_no);
  void open_link(const std::string &url);
  void open_media(const json &content, const std::string &name);
  bool run_foreground(const std::vector<std::string> &argv);
  void handle_pager_key(wint_t ch, bool fkey);
  void pager_layout(int width);

  Client &c_;
  bool quit_ = false;
  bool colors_ = false;
  int nick_colors_ = 0;
  Focus focus_ = F_INPUT;
  std::vector<RoomItem> items_;
  std::vector<MemberItem> members_;
  std::string current_;  // "" = status buffer
  bool sort_by_name_ = false;
  bool show_rooms_ = true, show_members_ = true;
  int room_sel_ = 0, room_scroll_ = 0;
  int member_sel_ = 0, member_scroll_ = 0;
  ChatView main_, thr_;
  std::string thread_;    // root event id of the open thread ("" = none)
  std::deque<TimelineEvent> thread_tl_;  // root + replies, rebuilt by timeline_for()

  std::wstring input_;
  size_t cur_ = 0;
  std::vector<std::wstring> history_;
  int hist_pos_ = -1;
  std::wstring saved_input_;
  std::string reply_to_, edit_of_, react_to_;
  std::string reply_label_;

  // completion state
  std::vector<std::wstring> comp_matches_;
  size_t comp_idx_ = 0, comp_start_ = 0, comp_len_ = 0;
  bool comp_active_ = false;

  // typing notifications
  int64_t typing_sent_ = 0;
  std::string typing_room_;

  // overlays
  std::deque<UiRequest> dialogs_;
  std::optional<UiRequest> prompt_;
  std::wstring prompt_input_;
  bool show_help_ = false;
  bool switcher_ = false;
  bool thread_list_ = false;
  int tl_sel_ = 0;
  std::optional<Pager> pager_;
  std::wstring sw_filter_;
  int sw_sel_ = 0;
};
