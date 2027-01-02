// SPDX-License-Identifier: GPL-3.0-or-later
//
// GSA Anisette provisioning request headers, persistent identity migration,
// and generation-checked off-lock provisioning coordination for idroid-anisetted.
// Kept independent of apple-auth headers so host tests compile and exercise the
// exact production implementation on macOS under ASan, UBSan, and TSan.
#pragma once

#include "daemon_setup.h"

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace idroid::anisette {

constexpr int kIdentitySchemaVersion = 2;
// Bumped whenever GSA ADI provisioning request headers change in a way that
// causes GsService2 to reject previously provisioned gsa_profile.bin blobs:
//   0 / unset: legacy X-Apple-Client-App-Name: Setup (<= 0.7.0-k90.3)
//   2: Xcode app identity headers + X-Apple-I-SRL-NO (>= 0.7.0-k90.4)
constexpr int kGsaHeaderVersion = 2;

constexpr const char* kClientInfoGsa =
    "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
constexpr const char* kProvUserAgent =
    "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
constexpr const char* kXcodeVersionGsa = "27.0 (27A5218g)";

inline std::string utc_iso8601(time_t t) {
  struct tm g{};
  gmtime_r(&t, &g);
  char buf[32];
  snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
           g.tm_year + 1900, g.tm_mon + 1, g.tm_mday,
           g.tm_hour, g.tm_min, g.tm_sec);
  return std::string(buf);
}

inline std::string to_hex(const uint8_t* data, size_t n, bool upper = false) {
  const char* lut = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s.push_back(lut[data[i] >> 4]);
    s.push_back(lut[data[i] & 0xf]);
  }
  return s;
}

inline bool from_hex(const std::string& hex, std::vector<uint8_t>& out) {
  if (hex.size() % 2 != 0) return false;
  out.resize(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < out.size(); ++i) {
    int hi = nibble(hex[2 * i]);
    int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

inline bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out) {
  int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > (4 << 20)) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t r = read(fd, out.data() + off, out.size() - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) {
      close(fd);
      return false;
    }
    off += static_cast<size_t>(r);
  }
  close(fd);
  return true;
}

inline bool write_file_atomic(const std::string& path, const void* data, size_t len) {
  return idroid_write_file_atomic_c(path.c_str(), data, len) == 0;
}

// Deterministic 10-char Apple Silicon serial derived identically to idroid-nacd.mm.
inline std::string derive_serial_number(const uint8_t* hw20, const std::string& device_id) {
  std::string seed = to_hex(hw20, 20, false) + ":" + device_id + ":nac-arm64-v1";
  uint8_t d1[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(seed.data(), static_cast<CC_LONG>(seed.size()), d1);
  static const char kAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  char ser[11];
  for (int i = 0; i < 10; ++i) ser[i] = kAlpha[d1[16 + i] & 31u];
  ser[10] = '\0';
  return std::string(ser);
}

inline NSDictionary<NSString*, NSString*>* build_gsa_provisioning_headers(
    const std::string& device_id,
    const std::string& local_user_hash,
    const std::string& serial_number,
    time_t now) {
  std::string ctime = utc_iso8601(now);
  return @{
    @"User-Agent": [NSString stringWithUTF8String:kProvUserAgent],
    @"Content-Type": @"application/x-www-form-urlencoded",
    @"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id.c_str()] ?: @"",
    @"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash.c_str()] ?: @"",
    @"X-MMe-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],
    @"Accept": @"text/x-xml-plist",
    @"X-Apple-Client-App-Name": @"Xcode",
    @"X-Apple-I-Client-Bundle-Id": @"com.apple.dt.Xcode",
    @"X-Apple-App-Info": @"com.apple.gs.xcode.auth",
    @"X-Xcode-Version": [NSString stringWithUTF8String:kXcodeVersionGsa],
    @"X-Apple-I-SRL-NO": [NSString stringWithUTF8String:serial_number.c_str()] ?: @"",
    @"X-Apple-I-Client-Time": [NSString stringWithUTF8String:ctime.c_str()] ?: @"",
    @"X-Apple-I-TimeZone": @"UTC",
    @"X-Apple-Locale": @"en_US",
  };
}

// Monotonic generation tracker guarded by `state_mu`. Ensures slow Apple HTTPS
// provisioning runs outside `state_mu` (under `prov_mu`, lock order `prov_mu -> state_mu`)
// without racing against concurrent erases, forced reprovisions, or external installs.
class EraTracker {
 public:
  uint64_t era() const noexcept { return era_; }
  bool has_fresh(bool present, uint64_t min_era) const noexcept {
    return present && value_era_ >= min_era;
  }
  uint64_t invalidate() noexcept { return ++era_; }
  void mark_installed() noexcept { value_era_ = era_; }
  void install_external() noexcept { value_era_ = ++era_; }

 private:
  uint64_t era_ = 1;
  uint64_t value_era_ = 0;
};

template <typename PresentFn, typename ClearFn, typename ProvisionFn,
          typename CommitFn, typename UseFn>
auto run_era_provisioned(std::mutex& state_mu,
                         std::mutex& prov_mu,
                         EraTracker& tracker,
                         bool force_reprovision,
                         PresentFn&& is_present_locked,
                         ClearFn&& clear_locked,
                         ProvisionFn&& provision_unlocked,
                         CommitFn&& commit_locked,
                         UseFn&& use_locked) -> decltype(use_locked()) {
  uint64_t min_era = 0;
  {
    std::lock_guard<std::mutex> lk(state_mu);
    if (force_reprovision) {
      min_era = tracker.invalidate();
      clear_locked();
    } else {
      if (is_present_locked()) return use_locked();
      min_era = tracker.era();
    }
  }

  std::lock_guard<std::mutex> prov_lk(prov_mu);
  for (int attempt = 0; attempt < 2; ++attempt) {
    uint64_t start_era = 0;
    {
      std::lock_guard<std::mutex> lk(state_mu);
      if (tracker.has_fresh(is_present_locked(), min_era)) return use_locked();
      start_era = tracker.era();
    }
    auto provisioned = provision_unlocked();
    if (!provisioned) return decltype(use_locked()){};
    std::lock_guard<std::mutex> lk(state_mu);
    if (tracker.era() == start_era) {
      commit_locked(std::move(*provisioned));
      tracker.mark_installed();
      return use_locked();
    }
    if (tracker.has_fresh(is_present_locked(), min_era)) return use_locked();
    if (!force_reprovision) break;
    min_era = tracker.era();
  }
  std::lock_guard<std::mutex> lk(state_mu);
  return use_locked();
}

struct IdentityRecord {
  std::string device_id;
  std::array<uint8_t, 20> hw{};
  std::string local_user_hash;
  std::string store_guid;
  std::string serial_number;
  std::string routing_info;
};

enum class IdentityLoadAction {
  kLoadedCurrent,
  kInvalidatedLegacyGsaProfile,
  kUpgradedLegacySchema,
  kCreatedFresh,
};

struct IdentityLoadResult {
  IdentityLoadAction action = IdentityLoadAction::kCreatedFresh;
  int previous_gsa_header_version = 0;
  bool had_legacy_gsa_state = false;
};

inline bool save_identity_record(const std::string& state_dir, const IdentityRecord& rec) {
  std::string hwh = to_hex(rec.hw.data(), rec.hw.size(), false);
  NSDictionary* j = @{
    @"schema_version": @(kIdentitySchemaVersion),
    @"gsa_header_version": @(kGsaHeaderVersion),
    @"device_id": [NSString stringWithUTF8String:rec.device_id.c_str()] ?: @"",
    @"hardware_hex": [NSString stringWithUTF8String:hwh.c_str()] ?: @"",
    @"local_user_hash": [NSString stringWithUTF8String:rec.local_user_hash.c_str()] ?: @"",
    @"store_guid": [NSString stringWithUTF8String:rec.store_guid.c_str()] ?: @"",
    @"routing_info": [NSString stringWithUTF8String:rec.routing_info.c_str()] ?: @"",
  };
  NSData* d = [NSJSONSerialization dataWithJSONObject:j options:NSJSONWritingPrettyPrinted error:nil];
  if (!d) return false;
  return write_file_atomic(state_dir + "/identity.json", d.bytes, d.length);
}

inline IdentityLoadResult load_or_create_identity_record(const std::string& state_dir,
                                                         IdentityRecord& out) {
  const std::string id_path = state_dir + "/identity.json";
  const std::string gsa_path = state_dir + "/gsa_profile.bin";
  const std::string store_path = state_dir + "/store_profile.bin";

  std::vector<uint8_t> raw;
  bool had_file = read_file_bytes(id_path, raw);
  if (had_file) {
    NSData* d = [NSData dataWithBytes:raw.data() length:raw.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if ([obj isKindOfClass:[NSDictionary class]]) {
      NSDictionary* j = (NSDictionary*)obj;
      NSNumber* ver = j[@"schema_version"];
      NSString* did = j[@"device_id"];
      NSString* hwh = j[@"hardware_hex"];
      NSString* luh = j[@"local_user_hash"];
      NSString* sg = j[@"store_guid"];
      NSString* ri = j[@"routing_info"];
      std::vector<uint8_t> hb;
      if ([ver isKindOfClass:[NSNumber class]] && [ver intValue] == kIdentitySchemaVersion &&
          [did isKindOfClass:[NSString class]] && did.length == 36 &&
          [hwh isKindOfClass:[NSString class]] && from_hex([hwh UTF8String], hb) && hb.size() == 20 &&
          [luh isKindOfClass:[NSString class]] && luh.length == 64 &&
          [sg isKindOfClass:[NSString class]] && sg.length == 12) {
        out.device_id = [did UTF8String];
        memcpy(out.hw.data(), hb.data(), 20);
        out.local_user_hash = [luh UTF8String];
        out.store_guid = [sg UTF8String];
        out.serial_number = derive_serial_number(out.hw.data(), out.device_id);
        out.routing_info = [ri isKindOfClass:[NSString class]] ? std::string([ri UTF8String]) : std::string();

        NSNumber* gsa_ver = [j[@"gsa_header_version"] isKindOfClass:[NSNumber class]]
            ? (NSNumber*)j[@"gsa_header_version"]
            : nil;
        int prev_gsa_ver = gsa_ver ? [gsa_ver intValue] : 0;
        if (prev_gsa_ver == kGsaHeaderVersion) {
          return {IdentityLoadAction::kLoadedCurrent, prev_gsa_ver, false};
        }

        // Preserve the machine identity, store_guid, Store AMD, MD, Configurator,
        // NAC, and FairPlay state across package upgrades, while dropping any
        // legacy gsa_profile.bin provisioned under older GSA headers.
        bool unlinked_gsa = (unlink(gsa_path.c_str()) == 0);
        bool had_routing = !out.routing_info.empty();
        out.routing_info.clear();
        (void)save_identity_record(state_dir, out);
        return {
          IdentityLoadAction::kInvalidatedLegacyGsaProfile,
          prev_gsa_ver,
          unlinked_gsa || had_routing,
        };
      }
    }
  }

  unlink(gsa_path.c_str());
  unlink(store_path.c_str());

  out.device_id = [[[NSUUID UUID] UUIDString] UTF8String];
  arc4random_buf(out.hw.data(), out.hw.size());
  uint8_t lu_raw[32];
  arc4random_buf(lu_raw, sizeof(lu_raw));
  out.local_user_hash = to_hex(lu_raw, sizeof(lu_raw), true);
  uint8_t sg_raw[6];
  arc4random_buf(sg_raw, sizeof(sg_raw));
  out.store_guid = to_hex(sg_raw, sizeof(sg_raw), true);
  out.serial_number = derive_serial_number(out.hw.data(), out.device_id);
  out.routing_info.clear();
  (void)save_identity_record(state_dir, out);
  return {
    had_file ? IdentityLoadAction::kUpgradedLegacySchema : IdentityLoadAction::kCreatedFresh,
    0,
    false,
  };
}

}  // namespace idroid::anisette
