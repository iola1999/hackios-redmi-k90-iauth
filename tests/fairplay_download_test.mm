// SPDX-License-Identifier: GPL-3.0-or-later
// Host test of src/fairplay_download_private.h; test_fairplay_download.py compiles
// and runs it under ASan+UBSan against a real loopback HTTP server.
#define IDROID_FAIRPLAY_DOWNLOADER_IMPL 1
#include "../src/fairplay_download_private.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

int g_failures = 0;

void fail(const char* expr, int line) {
  std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
  ++g_failures;
}

#define CHECK(expr) do { if (!(expr)) fail(#expr, __LINE__); } while (0)

void test_error_and_url_predicates() {
  using idroid::fairplay::is_abortable_fairplay_error;
  using idroid::fairplay::is_allowed_download_url;
  using idroid::fairplay::is_retryable_download_failure;

  NSError* lost = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNetworkConnectionLost userInfo:nil];
  NSError* timeout = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
  NSError* bad_url = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorBadURL userInfo:nil];

  CHECK(is_retryable_download_failure(lost, 0, false));
  CHECK(is_retryable_download_failure(timeout, 0, false));
  CHECK(!is_retryable_download_failure(lost, 0, true));
  CHECK(!is_retryable_download_failure(bad_url, 0, false));
  CHECK(is_retryable_download_failure(nil, 503, false));
  CHECK(is_retryable_download_failure(nil, 429, false));
  CHECK(is_retryable_download_failure(nil, 408, false));
  CHECK(!is_retryable_download_failure(nil, 404, false));
  CHECK(!is_retryable_download_failure(nil, 403, false));

  CHECK(is_abortable_fairplay_error(@"download: download HTTP 503"));
  CHECK(is_abortable_fairplay_error(@"timeout"));
  CHECK(is_abortable_fairplay_error(@"downloaded IPA is empty"));
  CHECK(is_abortable_fairplay_error(@"status HTTP 503"));
  CHECK(!is_abortable_fairplay_error(@"cancelled"));
  CHECK(!is_abortable_fairplay_error(@"no matching FairPlay credential"));
  CHECK(!is_abortable_fairplay_error(nil));

  CHECK(is_allowed_download_url([NSURL URLWithString:@"https://iosapps.itunes.apple.com/a.ipa"], false, false));
  CHECK(is_allowed_download_url([NSURL URLWithString:@"https://cdn.example.net/a.ipa"], true, false));
  CHECK(!is_allowed_download_url([NSURL URLWithString:@"https://cdn.example.net/a.ipa"], false, false));
  CHECK(!is_allowed_download_url([NSURL URLWithString:@"https://127.0.0.1/a.ipa"], true, false));
  CHECK(!is_allowed_download_url([NSURL URLWithString:@"http://iosapps.itunes.apple.com/a.ipa"], false, false));
  CHECK(is_allowed_download_url([NSURL URLWithString:@"http://127.0.0.1:12345/a.ipa"], false, true));
}

void test_sha256_regular_file(const std::string& base) {
  const std::string reg = base + "/abc.bin";
  FILE* fp = std::fopen(reg.c_str(), "wb");
  CHECK(fp != nullptr);
  if (fp) {
    std::fwrite("abc", 1, 3, fp);
    std::fclose(fp);
  }
  char hex[65]{};
  CHECK(idroid::fairplay::sha256_regular_file_hex(reg.c_str(), hex));
  CHECK(std::strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

  const std::string sym = base + "/sym_abc.bin";
  CHECK(symlink(reg.c_str(), sym.c_str()) == 0);
  CHECK(!idroid::fairplay::sha256_regular_file_hex(sym.c_str(), hex));
}

void test_loopback_transient_retry_and_non_retryable_404(const std::string& base) {
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(srv >= 0);
  int one = 1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sin.sin_port = 0;
  CHECK(bind(srv, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) == 0);
  socklen_t slen = sizeof(sin);
  CHECK(getsockname(srv, reinterpret_cast<struct sockaddr*>(&sin), &slen) == 0);
  const uint16_t port = ntohs(sin.sin_port);
  CHECK(listen(srv, 16) == 0);

  std::atomic<int> retry_hits{0};
  std::atomic<int> not_found_hits{0};
  std::atomic<bool> stop_srv{false};

  std::thread server([&]() {
    while (!stop_srv.load(std::memory_order_acquire)) {
      int cfd = accept(srv, nullptr, nullptr);
      if (cfd < 0) break;
      char req[2048]{};
      ssize_t n = read(cfd, req, sizeof(req) - 1);
      if (n <= 0) {
        close(cfd);
        continue;
      }
      std::string req_str(req, static_cast<size_t>(n));
      std::string resp;
      if (req_str.find("GET /flaky.ipa ") == 0) {
        int hit = retry_hits.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (hit <= 2) {
          resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
        } else {
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                 "Content-Length: 12\r\nConnection: close\r\n\r\nIPA_PAYLOAD!";
        }
      } else {
        not_found_hits.fetch_add(1, std::memory_order_acq_rel);
        resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
      }
      (void)write(cfd, resp.data(), resp.size());
      close(cfd);
    }
  });

  idroid::fairplay::DownloadOptions opts;
  opts.allow_insecure_url = true;
  opts.max_attempts = 4;
  opts.initial_backoff_ms = 20;
  opts.total_timeout_ms = 10000;

  // 1. Two transient 503 responses recover on attempt 3.
  const std::string dst_ok = base + "/downloaded.ipa";
  int retry_callbacks = 0;
  std::string err;
  const std::string flaky_url = "http://127.0.0.1:" + std::to_string(port) + "/flaky.ipa";
  bool ok = idroid::fairplay::download_to_file(
      flaky_url, {}, dst_ok, opts,
      []() { return false; },
      [&](int, int, const std::string&, bool, int) { ++retry_callbacks; },
      &err);
  CHECK(ok);
  CHECK(retry_hits.load() == 3);
  CHECK(retry_callbacks == 2);

  struct stat st{};
  CHECK(stat(dst_ok.c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0600);
  CHECK(st.st_size == 12);

  // 2. Non-retryable 404 stops after 1 attempt.
  const std::string dst_404 = base + "/missing.ipa";
  err.clear();
  bool ok404 = idroid::fairplay::download_to_file(
      "http://127.0.0.1:" + std::to_string(port) + "/missing.ipa",
      {}, dst_404, opts, []() { return false; }, nullptr, &err);
  CHECK(!ok404);
  CHECK(not_found_hits.load() == 1);
  CHECK(err == "download HTTP 404");

  // 3. Pre-cancelled job exits immediately without making network requests.
  err.clear();
  bool ok_cancel = idroid::fairplay::download_to_file(
      flaky_url, {}, base + "/cancelled.ipa", opts, []() { return true; }, nullptr, &err);
  CHECK(!ok_cancel);
  CHECK(err == "cancelled");
  CHECK(retry_hits.load() == 3);

  stop_srv.store(true, std::memory_order_release);
  close(srv);
  server.join();
}

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    if (argc != 2) {
      std::fprintf(stderr, "usage: %s <scratch-dir>\n", argv[0]);
      return 2;
    }
    test_error_and_url_predicates();
    test_sha256_regular_file(argv[1]);
    test_loopback_transient_retry_and_non_retryable_404(argv[1]);
    return g_failures == 0 ? 0 : 1;
  }
}
