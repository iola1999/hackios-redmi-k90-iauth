// SPDX-License-Identifier: GPL-3.0-or-later
//
// FairPlay CDN IPA download helper with transient failure retry, resume-data
// recovery, redirect host validation, and cancellation polling. Shared by
// idroid-fairplayd, AuthCompat error classification, and host unit tests.
#pragma once

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifdef IDROID_FAIRPLAY_DOWNLOADER_IMPL
@interface IDroidFairPlayDownloadDelegate : NSObject <NSURLSessionTaskDelegate>
@property (nonatomic, assign) BOOL blockedRedirect;
@property (nonatomic, assign) BOOL allowInsecureUrl;
@end
#endif

namespace idroid::fairplay {

inline int64_t monotonic_ms() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

inline bool is_ip_literal_or_local_host(NSString* host) {
  if (!host.length) return true;
  NSString* low = host.lowercaseString;
  if ([low isEqualToString:@"localhost"] || [low hasSuffix:@".localhost"] ||
      [low hasSuffix:@".local"] || [low hasSuffix:@".internal"]) {
    return true;
  }
  const char* c = low.UTF8String;
  if (!c) return true;
  if (strchr(c, ':') != nullptr || c[0] == '[') return true;
  struct in_addr v4{};
  if (inet_aton(c, &v4) != 0) return true;
  return false;
}

inline bool is_apple_cdn_host(NSString* host) {
  if (!host.length) return false;
  NSString* low = host.lowercaseString;
  return [low hasSuffix:@".apple.com"] || [low hasSuffix:@".mzstatic.com"] ||
         [low hasSuffix:@".cdn-apple.com"];
}

inline bool is_allowed_download_url(NSURL* url, bool is_redirect, bool allow_insecure_url) {
  if (!url) return false;
  NSString* scheme = url.scheme.lowercaseString;
  NSString* host = url.host.lowercaseString;
  if (!scheme.length || !host.length) return false;
  if (allow_insecure_url) {
    return [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"];
  }
  if (![scheme isEqualToString:@"https"]) return false;
  if (is_ip_literal_or_local_host(host)) return false;
  if (!is_redirect && !is_apple_cdn_host(host)) return false;
  return true;
}

inline bool is_retryable_download_failure(NSError* err, long status, bool blocked_redirect) {
  if (blocked_redirect) return false;
  if (err) {
    if (![err.domain isEqualToString:NSURLErrorDomain]) return false;
    switch (err.code) {
      case NSURLErrorTimedOut:
      case NSURLErrorCannotFindHost:
      case NSURLErrorCannotConnectToHost:
      case NSURLErrorNetworkConnectionLost:
      case NSURLErrorDNSLookupFailed:
      case NSURLErrorNotConnectedToInternet:
      case NSURLErrorSecureConnectionFailed:
      case NSURLErrorCannotLoadFromNetwork:
        return true;
      default:
        return false;
    }
  }
  return status == 408 || status == 429 || (status >= 500 && status <= 599);
}

// When a FairPlay authorization is imported, a CDN or daemon transport failure must
// abort AppInstallDownloadTask rather than falling back to installing an unlaunchable
// cryptid=1 IPA. Authorization-mismatch errors keep the original fallback path.
inline bool is_abortable_fairplay_error(NSString* err) {
  if (![err isKindOfClass:[NSString class]] || err.length == 0) return false;
  return [err hasPrefix:@"download:"] ||
         [err isEqualToString:@"timeout"] ||
         [err isEqualToString:@"downloaded IPA is empty"] ||
         [err hasPrefix:@"status HTTP "];
}

inline bool sha256_regular_file_hex(const char* path, char out_hex[65]) {
  if (!path || !path[0] || !out_hex) return false;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }
  const int fl = fcntl(fd, F_GETFL);
  if (fl >= 0 && (fl & O_NONBLOCK) != 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
  CC_SHA256_CTX ctx;
  CC_SHA256_Init(&ctx);
  uint8_t buf[65536];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      close(fd);
      return false;
    }
    if (n == 0) break;
    CC_SHA256_Update(&ctx, buf, static_cast<CC_LONG>(n));
  }
  close(fd);
  uint8_t dig[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256_Final(dig, &ctx);
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    out_hex[i * 2] = kHex[dig[i] >> 4];
    out_hex[i * 2 + 1] = kHex[dig[i] & 0x0f];
  }
  out_hex[64] = '\0';
  return true;
}

#ifdef IDROID_FAIRPLAY_DOWNLOADER_IMPL
inline bool move_file_private(const char* src, const std::string& dst, std::string* error) {
  unlink(dst.c_str());
  if (rename(src, dst.c_str()) == 0) {
    chmod(dst.c_str(), 0600);
    return true;
  }
  if (errno != EXDEV) {
    if (error) *error = "cannot save download (errno " + std::to_string(errno) + ")";
    return false;
  }
  int in_fd = open(src, O_RDONLY | O_CLOEXEC);
  if (in_fd < 0) {
    if (error) *error = "cannot read temporary download (errno " + std::to_string(errno) + ")";
    return false;
  }
  int out_fd = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (out_fd < 0) {
    int e = errno;
    close(in_fd);
    if (error) *error = "cannot create destination download (errno " + std::to_string(e) + ")";
    return false;
  }
  std::vector<uint8_t> buf(256 * 1024);
  bool ok = true;
  int last_err = 0;
  for (;;) {
    ssize_t r = read(in_fd, buf.data(), buf.size());
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) { ok = false; last_err = errno; break; }
    if (r == 0) break;
    size_t off = 0;
    while (off < static_cast<size_t>(r)) {
      ssize_t w = write(out_fd, buf.data() + off, static_cast<size_t>(r) - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { ok = false; last_err = errno; break; }
      off += static_cast<size_t>(w);
    }
    if (!ok) break;
  }
  if (ok && fchmod(out_fd, 0600) != 0) { ok = false; last_err = errno; }
  close(in_fd);
  close(out_fd);
  if (!ok) {
    unlink(dst.c_str());
    if (error) *error = "cannot copy download across filesystems (errno " + std::to_string(last_err) + ")";
    return false;
  }
  unlink(src);
  return true;
}

struct DownloadOptions {
  bool allow_insecure_url = false;
  int max_attempts = 4;
  int initial_backoff_ms = 2000;
  int64_t total_timeout_ms = 3600LL * 1000LL;
};

inline bool download_to_file(
    const std::string& url_text,
    const std::vector<std::pair<std::string, std::string>>& headers,
    const std::string& destination,
    const DownloadOptions& opts,
    const std::function<bool()>& is_cancelled,
    const std::function<void(int next_attempt, int max_attempts, const std::string& err,
                             bool has_resume, int wait_ms)>& on_retry,
    std::string* error) {
  @autoreleasepool {
    NSString* url_string = [NSString stringWithUTF8String:url_text.c_str()];
    NSURL* url = url_string.length ? [NSURL URLWithString:url_string] : nil;
    if (!is_allowed_download_url(url, false, opts.allow_insecure_url)) {
      if (error) *error = "disallowed source URL";
      return false;
    }

    NSMutableURLRequest* request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"GET";
    request.timeoutInterval = 3600.0;
    for (const auto& kv : headers) {
      if (kv.first.empty() || kv.first.find('\r') != std::string::npos ||
          kv.first.find('\n') != std::string::npos || kv.second.find('\r') != std::string::npos ||
          kv.second.find('\n') != std::string::npos) {
        continue;
      }
      [request setValue:[NSString stringWithUTF8String:kv.second.c_str()]
          forHTTPHeaderField:[NSString stringWithUTF8String:kv.first.c_str()]];
    }

    const int max_attempts = std::max(1, opts.max_attempts);
    const int64_t deadline = monotonic_ms() + std::max<int64_t>(1000, opts.total_timeout_ms);
    NSData* resume_data = nil;
    std::string last_error;

    for (int attempt = 1; attempt <= max_attempts; ++attempt) {
      if (is_cancelled && is_cancelled()) {
        if (error) *error = "cancelled";
        return false;
      }
      if (monotonic_ms() >= deadline) {
        if (error) *error = "download timed out";
        return false;
      }

      NSURLSessionConfiguration* config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      config.timeoutIntervalForRequest = 120.0;
      config.timeoutIntervalForResource = 3600.0;
      config.HTTPShouldSetCookies = NO;
      config.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
      config.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      IDroidFairPlayDownloadDelegate* delegate = [[IDroidFairPlayDownloadDelegate alloc] init];
      delegate.allowInsecureUrl = opts.allow_insecure_url ? YES : NO;
      NSURLSession* session = [NSURLSession sessionWithConfiguration:config
                                                            delegate:delegate
                                                       delegateQueue:nil];

      const bool using_resume = (resume_data.length > 0);
      NSData* attempt_resume = resume_data;
      resume_data = nil;
      const std::string dest_copy = destination;

      struct AttemptResult {
        std::atomic<bool> aborted{false};
        std::string local_error;
        long status = 0;
        bool is_http = false;
        bool moved = false;
        bool retryable = false;
        NSData* next_resume = nil;
      };
      auto state = std::make_shared<AttemptResult>();
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);

      void (^completion)(NSURL*, NSURLResponse*, NSError*) =
          ^(NSURL* location, NSURLResponse* response, NSError* err) {
            @autoreleasepool {
              if (state->aborted.load(std::memory_order_acquire)) {
                dispatch_semaphore_signal(sem);
                return;
              }
              if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                state->is_http = true;
                state->status = [(NSHTTPURLResponse*)response statusCode];
              }
              if (delegate.blockedRedirect) {
                state->local_error = "disallowed redirect URL";
              } else if (err) {
                const char* dom = err.domain.UTF8String ?: "NSError";
                state->local_error = std::string("download error ") + dom + ":" +
                                     std::to_string(static_cast<long>(err.code));
                state->retryable = is_retryable_download_failure(err, state->status, false);
                id rd = err.userInfo[NSURLSessionDownloadTaskResumeData];
                if ([rd isKindOfClass:[NSData class]] && [(NSData*)rd length] > 0) {
                  state->next_resume = (NSData*)rd;
                }
              } else if (!state->is_http) {
                state->local_error = "non-HTTP download response";
                state->retryable = true;
              } else if (state->status != 200 && !(using_resume && state->status == 206)) {
                state->local_error = "download HTTP " + std::to_string(state->status);
                state->retryable = is_retryable_download_failure(nil, state->status, false) ||
                                   (using_resume && (state->status == 400 || state->status == 416));
              } else if (!location) {
                state->local_error = "download produced no file";
                state->retryable = true;
              } else {
                std::string move_err;
                if (!move_file_private(location.fileSystemRepresentation, dest_copy, &move_err)) {
                  state->local_error = move_err;
                } else {
                  state->moved = true;
                }
              }
              dispatch_semaphore_signal(sem);
            }
          };

      NSURLSessionDownloadTask* task = using_resume
          ? [session downloadTaskWithResumeData:attempt_resume completionHandler:completion]
          : [session downloadTaskWithRequest:request completionHandler:completion];
      [task resume];

      bool finished = false;
      bool cancelled = false;
      while (!finished && monotonic_ms() < deadline) {
        if (is_cancelled && is_cancelled()) {
          cancelled = true;
          break;
        }
        finished = dispatch_semaphore_wait(
                       sem, dispatch_time(DISPATCH_TIME_NOW, 100 * int64_t(NSEC_PER_MSEC))) == 0;
      }
      if (cancelled || !finished) {
        state->aborted.store(true, std::memory_order_release);
        [task cancel];
        [session invalidateAndCancel];
        if (error) *error = cancelled ? "cancelled" : "download timed out";
        return false;
      }
      [session finishTasksAndInvalidate];

      if (state->local_error.empty() && state->moved) return true;
      last_error = state->local_error.empty() ? "download did not finish" : state->local_error;
      if (!state->retryable || attempt >= max_attempts || monotonic_ms() >= deadline) {
        if (error) *error = last_error;
        return false;
      }
      resume_data = state->next_resume;
      const int backoff_ms = std::max(1, opts.initial_backoff_ms) * (1 << (attempt - 1));
      if (on_retry) {
        on_retry(attempt + 1, max_attempts, last_error, resume_data.length > 0, backoff_ms);
      }
      const int64_t wake_at = std::min(deadline, monotonic_ms() + backoff_ms);
      while (monotonic_ms() < wake_at) {
        if (is_cancelled && is_cancelled()) {
          if (error) *error = "cancelled";
          return false;
        }
        const int64_t rem_ms = wake_at - monotonic_ms();
        if (rem_ms <= 0) break;
        usleep(static_cast<useconds_t>(std::min<int64_t>(rem_ms, 200) * 1000));
      }
    }
    if (error) *error = last_error.empty() ? "download did not finish" : last_error;
    return false;
  }
}
#endif

}  // namespace idroid::fairplay

#ifdef IDROID_FAIRPLAY_DOWNLOADER_IMPL
@implementation IDroidFairPlayDownloadDelegate

- (void)URLSession:(NSURLSession*)session
                          task:(NSURLSessionTask*)task
    willPerformHTTPRedirection:(NSHTTPURLResponse*)response
                    newRequest:(NSURLRequest*)request
             completionHandler:(void (^)(NSURLRequest*))completionHandler {
  (void)session;
  (void)task;
  (void)response;
  if (request.URL && idroid::fairplay::is_allowed_download_url(request.URL, true, self.allowInsecureUrl)) {
    completionHandler(request);
  } else {
    self.blockedRedirect = YES;
    completionHandler(nil);
  }
}

@end
#endif
