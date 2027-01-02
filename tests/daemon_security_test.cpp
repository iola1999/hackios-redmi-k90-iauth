// SPDX-License-Identifier: GPL-3.0-or-later
// Host test of src/local_request_guard.h and src/daemon_setup.h;
// test_daemon_security.py compiles and runs it under ASan+UBSan and TSan.
#include "../src/daemon_setup.h"
#include "../src/local_request_guard.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

std::atomic<int> g_failures{0};

void fail(const char* expr, int line) {
  std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
  g_failures.fetch_add(1, std::memory_order_relaxed);
}

#define CHECK(expr) do { if (!(expr)) fail(#expr, __LINE__); } while (0)

void check_req(bool want, const std::string& headers, int line) {
  const std::string head = "POST /store/erase HTTP/1.1\r\n" + headers;
  if (idroid::is_local_client_request(head) != want) {
    std::fprintf(stderr, "FAIL line %d: expected %s for headers: %s\n",
                 line, want ? "allowed" : "rejected", headers.c_str());
    g_failures.fetch_add(1, std::memory_order_relaxed);
  }
}

void test_local_request_guard() {
  // Allowed native clients: AuthCompat POSIX sockets, NSURLSession (K90 Control / iAuth / selftest), curl.
  check_req(true, "Host: 127.0.0.1:6969\r\nContent-Length: 0\r\n\r\n", __LINE__);
  check_req(true, "Host: 127.0.0.1\r\n\r\n", __LINE__);
  check_req(true, "Host: localhost:19836\r\nUser-Agent: curl/8.7\r\n\r\n", __LINE__);
  check_req(true, "Host: LOCALHOST\r\n\r\n", __LINE__);
  check_req(true, "Host: [::1]:6968\r\n\r\n", __LINE__);
  check_req(true, "Host: [::1]\r\n\r\n", __LINE__);
  check_req(true, "\r\n", __LINE__);
  check_req(true, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: none\r\n\r\n", __LINE__);
  check_req(true, "Host: 127.0.0.1:6969\r\nsec-fetch-site: NONE\r\n", __LINE__);

  // Browser cross-origin / subresource / form POST requests.
  check_req(false, "Host: 127.0.0.1:6969\r\nOrigin: https://evil.example\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:6969\r\norigin: null\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: cross-site\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: same-site\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: same-origin\r\n\r\n", __LINE__);

  // DNS rebinding, malformed ports, and duplicate Host smuggling.
  check_req(false, "Host: evil.example:6969\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1.evil.example\r\n\r\n", __LINE__);
  check_req(false, "Host: \r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:0\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:70000\r\n\r\n", __LINE__);
  check_req(false, "Host: [::2]:6969\r\n\r\n", __LINE__);
  check_req(false, "Host: 127.0.0.1:6969\r\nHost: evil.example\r\n\r\n", __LINE__);
}

void test_client_limiter_and_busy_response() {
  idroid::ClientLimiter limiter(4);
  CHECK(limiter.active() == 0);
  CHECK(limiter.try_acquire());
  CHECK(limiter.try_acquire());
  CHECK(limiter.try_acquire());
  CHECK(limiter.try_acquire());
  CHECK(!limiter.try_acquire());
  CHECK(limiter.active() == 4);

  {
    idroid::ClientSlot slot(limiter);
  }
  CHECK(limiter.active() == 3);
  limiter.release();
  limiter.release();
  limiter.release();
  CHECK(limiter.active() == 0);

  // Concurrent TSan stress with kMaxDaemonClients = 16.
  idroid::ClientLimiter daemon_lim;
  std::atomic<int> peak{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 12; ++i) {
    threads.emplace_back([&]() {
      for (int iter = 0; iter < 200; ++iter) {
        if (daemon_lim.try_acquire()) {
          idroid::ClientSlot slot(daemon_lim);
          int cur = daemon_lim.active();
          CHECK(cur >= 1 && cur <= idroid::kMaxDaemonClients);
          int prev = peak.load(std::memory_order_relaxed);
          while (cur > prev && !peak.compare_exchange_weak(prev, cur, std::memory_order_relaxed)) {}
        }
      }
    });
  }
  for (auto& th : threads) th.join();
  CHECK(daemon_lim.active() == 0);
  CHECK(peak.load() <= idroid::kMaxDaemonClients);

  // Verify 503 JSON busy response over a real socketpair.
  int fds[2] = {-1, -1};
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  idroid::reject_busy_client_json(fds[0]);
  char buf[512]{};
  ssize_t n = read(fds[1], buf, sizeof(buf) - 1);
  close(fds[1]);
  CHECK(n > 0);
  std::string resp(buf, static_cast<size_t>(n));
  CHECK(resp.find("HTTP/1.1 503 Service Unavailable\r\n") == 0);
  CHECK(resp.find("{\"ok\":false,\"error\":\"busy\"}") != std::string::npos);
}

std::string slurp(const std::string& path) {
  FILE* fp = std::fopen(path.c_str(), "rb");
  if (!fp) return "";
  std::string out;
  char buf[256];
  size_t n = 0;
  while ((n = std::fread(buf, 1, sizeof(buf), fp)) > 0) out.append(buf, n);
  std::fclose(fp);
  return out;
}

void test_safe_tmp_logs_and_sinf_cache(const std::string& base) {
  const std::string victim = base + "/victim.txt";
  CHECK(idroid_write_file_atomic_c(victim.c_str(), "UNTOUCHED", 9) == 0);

  // 1. Regular log open + rotation.
  const std::string log_file = base + "/daemon.log";
  const std::string log_bak = base + "/daemon.log.1";
  FILE* fp = idroid_open_log_at(log_file.c_str(), 0644);
  CHECK(fp != nullptr);
  if (fp) {
    std::fputs("hello\n", fp);
    std::fclose(fp);
  }
  CHECK(slurp(log_file) == "hello\n");

  idroid_append_rotating_log(log_file.c_str(), log_bak.c_str(), 0666, 4, "rotated\n", 8);
  CHECK(slurp(log_bak) == "hello\n");
  CHECK(slurp(log_file) == "rotated\n");

  // 2. Planted symlink at log path must be refused without touching victim.
  const std::string sym_log = base + "/sym.log";
  CHECK(symlink(victim.c_str(), sym_log.c_str()) == 0);
  CHECK(idroid_open_log_at(sym_log.c_str(), 0644) == nullptr);
  idroid_append_rotating_log(sym_log.c_str(), nullptr, 0666, 1024, "ATTACK\n", 7);
  CHECK(slurp(victim) == "UNTOUCHED");

  // 3. Planted FIFO at log path must return immediately without blocking.
  const std::string fifo_log = base + "/fifo.log";
  CHECK(mkfifo(fifo_log.c_str(), 0666) == 0);
  const auto t0 = std::chrono::steady_clock::now();
  CHECK(idroid_open_log_at(fifo_log.c_str(), 0644) == nullptr);
  idroid_append_rotating_log(fifo_log.c_str(), nullptr, 0666, 1024, "FIFO\n", 5);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  CHECK(elapsed_ms < 200);

  // 4. Planted directory at log path must be refused.
  const std::string dir_log = base + "/dir.log";
  CHECK(mkdir(dir_log.c_str(), 0755) == 0);
  CHECK(idroid_open_log_at(dir_log.c_str(), 0644) == nullptr);

  // 5. SINF cache write/read on regular file, symlink, FIFO, and planted hardlink.
  const std::string sinf_path = base + "/idroid_sinf_42.bin";
  CHECK(symlink(victim.c_str(), sinf_path.c_str()) == 0);
  void* rbuf = nullptr;
  size_t rlen = 0;
  // Reading a planted symlink must fail.
  CHECK(idroid_read_tmp_cache_file(sinf_path.c_str(), 1024, &rbuf, &rlen) != 0);
  // Writing replaces the symlink entry without touching victim.
  CHECK(idroid_write_tmp_cache_file(sinf_path.c_str(), "SINF1", 5, 0600) == 0);
  CHECK(slurp(victim) == "UNTOUCHED");
  CHECK(idroid_read_tmp_cache_file(sinf_path.c_str(), 1024, &rbuf, &rlen) == 0);
  CHECK(rlen == 5 && std::memcmp(rbuf, "SINF1", 5) == 0);
  std::free(rbuf);

  // Planted hardlink to victim at sinf_path must NOT truncate or overwrite victim.
  CHECK(unlink(sinf_path.c_str()) == 0);
  CHECK(link(victim.c_str(), sinf_path.c_str()) == 0);
  CHECK(idroid_write_tmp_cache_file(sinf_path.c_str(), "SINF2", 5, 0600) == 0);
  CHECK(slurp(victim) == "UNTOUCHED");
  CHECK(slurp(sinf_path) == "SINF2");

  // Planted FIFO at sinf_path must NOT block read or write.
  CHECK(unlink(sinf_path.c_str()) == 0);
  CHECK(mkfifo(sinf_path.c_str(), 0666) == 0);
  const auto t1 = std::chrono::steady_clock::now();
  CHECK(idroid_read_tmp_cache_file(sinf_path.c_str(), 1024, &rbuf, &rlen) != 0);
  CHECK(idroid_write_tmp_cache_file(sinf_path.c_str(), "SINF3", 5, 0600) == 0);
  const auto fifo_sinf_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t1).count();
  CHECK(fifo_sinf_ms < 200);
  CHECK(slurp(sinf_path) == "SINF3");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <scratch-dir>\n", argv[0]);
    return 2;
  }
  test_local_request_guard();
  test_client_limiter_and_busy_response();
  test_safe_tmp_logs_and_sinf_cache(argv[1]);
  return g_failures.load() == 0 ? 0 : 1;
}
