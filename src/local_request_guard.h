// SPDX-License-Identifier: GPL-3.0-or-later
//
// Loopback HTTP request origin/host guard and in-flight connection limiter for
// the local root daemons (idroid-anisetted, idroid-nacd, idroid-fairplayd).
#pragma once

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace idroid {

constexpr int kMaxDaemonClients = 16;

inline bool ascii_iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    char x = a[i];
    char y = b[i];
    if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
    if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
    if (x != y) return false;
  }
  return true;
}

inline std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

inline bool is_valid_port_suffix(std::string_view port) {
  if (port.empty() || port.size() > 5) return false;
  unsigned long val = 0;
  for (char c : port) {
    if (c < '0' || c > '9') return false;
    val = val * 10 + static_cast<unsigned long>(c - '0');
  }
  return val >= 1 && val <= 65535;
}

inline bool is_loopback_host(std::string_view host) {
  if (host.empty()) return false;
  if (host.front() == '[') {
    const size_t close_br = host.find(']');
    if (close_br == std::string_view::npos) return false;
    const std::string_view addr = host.substr(0, close_br + 1);
    const std::string_view rest = host.substr(close_br + 1);
    if (!rest.empty()) {
      if (rest.front() != ':' || !is_valid_port_suffix(rest.substr(1))) return false;
    }
    return addr == "[::1]";
  }
  const size_t colon = host.find(':');
  if (colon != std::string_view::npos) {
    if (!is_valid_port_suffix(host.substr(colon + 1))) return false;
    host = host.substr(0, colon);
  }
  return host == "127.0.0.1" || ascii_iequals(host, "localhost");
}

// `head` holds the HTTP request line and header lines. Rejects requests that:
//   - carry an Origin header (cross-origin fetch, XHR, and browser POSTs),
//   - carry a Sec-Fetch-Site header other than "none" (web page subresources/links),
//   - carry a non-loopback Host header (DNS rebinding) or multiple Host headers.
inline bool is_local_client_request(std::string_view head) {
  size_t pos = head.find("\r\n");  // skip request line
  int host_headers = 0;
  while (pos != std::string_view::npos) {
    pos += 2;
    if (pos >= head.size()) break;
    const size_t end = head.find("\r\n", pos);
    const std::string_view line =
        head.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos);
    pos = end;
    if (line.empty()) break;
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    const std::string_view name = line.substr(0, colon);
    const std::string_view value = trim_ows(line.substr(colon + 1));
    if (ascii_iequals(name, "origin")) return false;
    if (ascii_iequals(name, "sec-fetch-site") && !ascii_iequals(value, "none")) return false;
    if (ascii_iequals(name, "host")) {
      ++host_headers;
      if (host_headers > 1 || !is_loopback_host(value)) return false;
    }
  }
  return true;
}

class ClientLimiter {
 public:
  explicit constexpr ClientLimiter(int max_clients = kMaxDaemonClients)
      : max_clients_(max_clients) {}

  bool try_acquire() noexcept {
    int cur = active_.load(std::memory_order_relaxed);
    while (cur < max_clients_) {
      if (active_.compare_exchange_weak(cur, cur + 1,
                                        std::memory_order_acq_rel,
                                        std::memory_order_relaxed)) {
        return true;
      }
    }
    return false;
  }

  void release() noexcept {
    active_.fetch_sub(1, std::memory_order_acq_rel);
  }

  int active() const noexcept {
    return active_.load(std::memory_order_acquire);
  }

 private:
  const int max_clients_;
  std::atomic<int> active_{0};
};

class ClientSlot {
 public:
  explicit ClientSlot(ClientLimiter& limiter) noexcept : limiter_(limiter) {}
  ClientSlot(const ClientSlot&) = delete;
  ClientSlot& operator=(const ClientSlot&) = delete;
  ~ClientSlot() { limiter_.release(); }

 private:
  ClientLimiter& limiter_;
};

// Bounded non-hanging 503 response used on the accept loop when ClientLimiter is full.
inline void reject_busy_client_json(int cfd) {
  struct timeval tv{2, 0};
  (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  static constexpr char kBody[] = "{\"ok\":false,\"error\":\"busy\"}";
  char resp[256];
  const int n = std::snprintf(resp, sizeof(resp),
                              "HTTP/1.1 503 Service Unavailable\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Cache-Control: no-store\r\n"
                              "Connection: close\r\n\r\n%s",
                              sizeof(kBody) - 1, kBody);
  if (n > 0) {
    size_t off = 0;
    const size_t total = static_cast<size_t>(n);
    while (off < total) {
      ssize_t w = write(cfd, resp + off, total - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) break;
      off += static_cast<size_t>(w);
    }
  }
  close(cfd);
}

}  // namespace idroid
