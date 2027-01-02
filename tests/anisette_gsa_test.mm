// SPDX-License-Identifier: GPL-3.0-or-later
// Host test of src/anisette_gsa_private.h; test_anisette_gsa.py compiles and runs it
// under both ASan+UBSan and TSan.
#include "../src/anisette_gsa_private.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<int> g_failures{0};

void fail(const char* expr, int line) {
  std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
  g_failures.fetch_add(1, std::memory_order_relaxed);
}

#define CHECK(expr) do { if (!(expr)) fail(#expr, __LINE__); } while (0)

bool file_exists(const std::string& path) {
  struct stat st{};
  return lstat(path.c_str(), &st) == 0;
}

NSDictionary* read_json_dict(const std::string& path) {
  std::vector<uint8_t> raw;
  if (!idroid::anisette::read_file_bytes(path, raw)) return nil;
  NSData* d = [NSData dataWithBytes:raw.data() length:raw.size()];
  id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary*)obj : nil;
}

void test_gsa_xcode_provisioning_headers() {
  const std::string dev_id = "11111111-2222-4333-8444-555555555555";
  const std::string lu_hash(64, 'A');
  const uint8_t hw[20] = {
      0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
      0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05,
  };
  const std::string serial = idroid::anisette::derive_serial_number(hw, dev_id);
  CHECK(serial.size() == 10);

  const time_t fixed_time = 1767312000;  // 2026-01-02T00:00:00Z
  NSDictionary<NSString*, NSString*>* hdrs =
      idroid::anisette::build_gsa_provisioning_headers(dev_id, lu_hash, serial, fixed_time);

  CHECK(hdrs != nil);
  CHECK(hdrs.count == 14);
  CHECK([hdrs[@"User-Agent"] isEqualToString:@"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"]);
  CHECK([hdrs[@"Content-Type"] isEqualToString:@"application/x-www-form-urlencoded"]);
  CHECK([hdrs[@"X-Mme-Device-Id"] isEqualToString:@(dev_id.c_str())]);
  CHECK([hdrs[@"X-Apple-I-MD-LU"] isEqualToString:@(lu_hash.c_str())]);
  CHECK([hdrs[@"X-MMe-Client-Info"] isEqualToString:
      @"<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"]);
  CHECK([hdrs[@"Accept"] isEqualToString:@"text/x-xml-plist"]);
  CHECK([hdrs[@"X-Apple-Client-App-Name"] isEqualToString:@"Xcode"]);
  CHECK([hdrs[@"X-Apple-I-Client-Bundle-Id"] isEqualToString:@"com.apple.dt.Xcode"]);
  CHECK([hdrs[@"X-Apple-App-Info"] isEqualToString:@"com.apple.gs.xcode.auth"]);
  CHECK([hdrs[@"X-Xcode-Version"] isEqualToString:@"27.0 (27A5218g)"]);
  CHECK([hdrs[@"X-Apple-I-SRL-NO"] isEqualToString:@(serial.c_str())]);
  CHECK([hdrs[@"X-Apple-I-Client-Time"] isEqualToString:@"2026-01-02T00:00:00Z"]);
  CHECK([hdrs[@"X-Apple-I-TimeZone"] isEqualToString:@"UTC"]);
  CHECK([hdrs[@"X-Apple-Locale"] isEqualToString:@"en_US"]);
}

void test_upgrade_from_k90_3_invalidates_only_gsa_profile(const std::string& base_dir) {
  const std::string dir = base_dir + "/upgrade_k90_3";
  CHECK(mkdir(dir.c_str(), 0755) == 0);
  CHECK(mkdir((dir + "/fairplay").c_str(), 0700) == 0);

  const std::string dev_id = "ABCDEF01-2345-4678-9ABC-DEF012345678";
  const std::string hw_hex = "00112233445566778899aabbccddeeff01234567";
  const std::string lu_hash = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
  const std::string store_guid = "AABBCCDDEEFF";

  NSDictionary* legacy_id = @{
    @"schema_version": @2,
    @"device_id": @(dev_id.c_str()),
    @"hardware_hex": @(hw_hex.c_str()),
    @"local_user_hash": @(lu_hash.c_str()),
    @"store_guid": @(store_guid.c_str()),
    @"routing_info": @"17106176",
  };
  NSData* id_bytes = [NSJSONSerialization dataWithJSONObject:legacy_id
                                                     options:NSJSONWritingPrettyPrinted
                                                       error:nil];
  CHECK(id_bytes != nil);
  CHECK(idroid::anisette::write_file_atomic(dir + "/identity.json", id_bytes.bytes, id_bytes.length));
  CHECK(idroid::anisette::write_file_atomic(dir + "/gsa_profile.bin", "stale-setup-adi", 15));
  CHECK(idroid::anisette::write_file_atomic(dir + "/store_profile.bin", "valid-store-amd", 15));
  CHECK(idroid::anisette::write_file_atomic(dir + "/md_12345.bin", "valid-md", 8));
  CHECK(idroid::anisette::write_file_atomic(dir + "/configurator_session.json", "{\"dsid\":\"1\"}", 12));
  CHECK(idroid::anisette::write_file_atomic(dir + "/fairplay/authorization.fpauth", "IPATFPA1", 8));

  idroid::anisette::IdentityRecord loaded;
  auto res = idroid::anisette::load_or_create_identity_record(dir, loaded);
  CHECK(res.action == idroid::anisette::IdentityLoadAction::kInvalidatedLegacyGsaProfile);
  CHECK(res.previous_gsa_header_version == 0);
  CHECK(res.had_legacy_gsa_state);

  CHECK(loaded.device_id == dev_id);
  CHECK(idroid::anisette::to_hex(loaded.hw.data(), loaded.hw.size(), false) == hw_hex);
  CHECK(loaded.local_user_hash == lu_hash);
  CHECK(loaded.store_guid == store_guid);
  CHECK(loaded.serial_number == idroid::anisette::derive_serial_number(loaded.hw.data(), dev_id));
  CHECK(loaded.routing_info.empty());

  CHECK(!file_exists(dir + "/gsa_profile.bin"));
  CHECK(file_exists(dir + "/store_profile.bin"));
  CHECK(file_exists(dir + "/md_12345.bin"));
  CHECK(file_exists(dir + "/configurator_session.json"));
  CHECK(file_exists(dir + "/fairplay/authorization.fpauth"));

  NSDictionary* migrated = read_json_dict(dir + "/identity.json");
  CHECK(migrated != nil);
  CHECK([migrated[@"schema_version"] isEqualToNumber:@2]);
  CHECK([migrated[@"gsa_header_version"] isEqualToNumber:@(idroid::anisette::kGsaHeaderVersion)]);
  CHECK([migrated[@"device_id"] isEqualToString:@(dev_id.c_str())]);
  CHECK([migrated[@"store_guid"] isEqualToString:@(store_guid.c_str())]);
  CHECK([migrated[@"routing_info"] isEqualToString:@""]);

  struct stat st{};
  CHECK(stat((dir + "/identity.json").c_str(), &st) == 0);
  CHECK((st.st_mode & 0777) == 0600);

  loaded.routing_info = "17106176";
  CHECK(idroid::anisette::save_identity_record(dir, loaded));
  CHECK(idroid::anisette::write_file_atomic(dir + "/gsa_profile.bin", "xcode-adi-v2", 12));

  idroid::anisette::IdentityRecord restarted;
  auto res2 = idroid::anisette::load_or_create_identity_record(dir, restarted);
  CHECK(res2.action == idroid::anisette::IdentityLoadAction::kLoadedCurrent);
  CHECK(res2.previous_gsa_header_version == idroid::anisette::kGsaHeaderVersion);
  CHECK(!res2.had_legacy_gsa_state);
  CHECK(restarted.device_id == dev_id);
  CHECK(restarted.routing_info == "17106176");
  CHECK(file_exists(dir + "/gsa_profile.bin"));
}

void test_fresh_and_legacy_schema_clear_orphan_profiles(const std::string& base_dir) {
  const std::string fresh_dir = base_dir + "/fresh_orphan";
  CHECK(mkdir(fresh_dir.c_str(), 0755) == 0);
  CHECK(idroid::anisette::write_file_atomic(fresh_dir + "/gsa_profile.bin", "orphan-gsa", 10));
  CHECK(idroid::anisette::write_file_atomic(fresh_dir + "/store_profile.bin", "orphan-store", 12));

  idroid::anisette::IdentityRecord fresh_rec;
  auto fresh_res = idroid::anisette::load_or_create_identity_record(fresh_dir, fresh_rec);
  CHECK(fresh_res.action == idroid::anisette::IdentityLoadAction::kCreatedFresh);
  CHECK(fresh_rec.device_id.size() == 36);
  CHECK(fresh_rec.local_user_hash.size() == 64);
  CHECK(fresh_rec.store_guid.size() == 12);
  CHECK(fresh_rec.serial_number.size() == 10);
  CHECK(!file_exists(fresh_dir + "/gsa_profile.bin"));
  CHECK(!file_exists(fresh_dir + "/store_profile.bin"));

  const std::string v1_dir = base_dir + "/schema_v1";
  CHECK(mkdir(v1_dir.c_str(), 0755) == 0);
  const char* v1_json = "{\"schema_version\":1,\"device_id\":\"old\"}";
  CHECK(idroid::anisette::write_file_atomic(v1_dir + "/identity.json", v1_json, strlen(v1_json)));
  CHECK(idroid::anisette::write_file_atomic(v1_dir + "/gsa_profile.bin", "v1-gsa", 6));
  CHECK(idroid::anisette::write_file_atomic(v1_dir + "/store_profile.bin", "v1-store", 8));

  idroid::anisette::IdentityRecord v2_rec;
  auto v2_res = idroid::anisette::load_or_create_identity_record(v1_dir, v2_rec);
  CHECK(v2_res.action == idroid::anisette::IdentityLoadAction::kUpgradedLegacySchema);
  CHECK(!file_exists(v1_dir + "/gsa_profile.bin"));
  CHECK(!file_exists(v1_dir + "/store_profile.bin"));
  NSDictionary* v2_saved = read_json_dict(v1_dir + "/identity.json");
  CHECK([v2_saved[@"schema_version"] isEqualToNumber:@2]);
  CHECK([v2_saved[@"gsa_header_version"] isEqualToNumber:@(idroid::anisette::kGsaHeaderVersion)]);
}

void test_off_lock_provisioning_concurrency_and_eras() {
  struct MockHarness {
    std::mutex prov_mu;
    std::mutex state_mu;
    idroid::anisette::EraTracker tracker;
    int installed_token = 0;
    uint64_t hits = 0;
    std::atomic<int> prov_calls{0};
    std::atomic<bool> in_network{false};
  } h;

  // 1. Slow provisioning runs off state_mu (health reads return immediately) and
  //    concurrent cold callers coalesce onto a single network round.
  std::vector<std::thread> callers;
  std::vector<int> results(4, 0);
  for (int i = 0; i < 4; ++i) {
    callers.emplace_back([&, i]() {
      results[i] = idroid::anisette::run_era_provisioned(
          h.state_mu, h.prov_mu, h.tracker, false,
          [&]() { return h.installed_token != 0; },
          [&]() { h.installed_token = 0; },
          [&]() -> std::optional<int> {
            int tok = h.prov_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
            h.in_network.store(true, std::memory_order_release);
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            h.in_network.store(false, std::memory_order_release);
            return tok;
          },
          [&](int&& tok) { h.installed_token = tok; },
          [&]() -> int {
            if (h.installed_token == 0) return 0;
            ++h.hits;
            return h.installed_token;
          });
    });
  }
  while (!h.in_network.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto t0 = std::chrono::steady_clock::now();
  bool health_saw_unprovisioned = false;
  {
    std::lock_guard<std::mutex> lk(h.state_mu);
    health_saw_unprovisioned = (h.installed_token == 0);
  }
  const auto health_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  CHECK(health_saw_unprovisioned);
  CHECK(health_ms < 40);
  for (auto& th : callers) th.join();
  CHECK(h.prov_calls.load() == 1);
  for (int r : results) CHECK(r == 1);

  // 2. Explicit erase during in-flight provisioning must not be overwritten.
  {
    std::lock_guard<std::mutex> lk(h.state_mu);
    (void)h.tracker.invalidate();
    h.installed_token = 0;
  }
  std::atomic<bool> round2_started{false};
  int erased_res = -1;
  std::thread t_prov([&]() {
    erased_res = idroid::anisette::run_era_provisioned(
        h.state_mu, h.prov_mu, h.tracker, false,
        [&]() { return h.installed_token != 0; },
        [&]() { h.installed_token = 0; },
        [&]() -> std::optional<int> {
          int tok = h.prov_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
          round2_started.store(true, std::memory_order_release);
          std::this_thread::sleep_for(std::chrono::milliseconds(60));
          return tok;
        },
        [&](int&& tok) { h.installed_token = tok; },
        [&]() -> int { return h.installed_token; });
  });
  while (!round2_started.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  {
    std::lock_guard<std::mutex> lk(h.state_mu);
    (void)h.tracker.invalidate();
    h.installed_token = 0;
  }
  t_prov.join();
  CHECK(erased_res == 0);
  {
    std::lock_guard<std::mutex> lk(h.state_mu);
    CHECK(h.installed_token == 0);
  }

  // 3. Forced reprovision arriving during an older in-flight round must obtain a
  //    fresh post-invalidation round rather than adopting the stale pre-reset round.
  std::atomic<bool> round3_started{false};
  int stale_caller = -1;
  int forced_caller = -1;
  std::thread t_old([&]() {
    stale_caller = idroid::anisette::run_era_provisioned(
        h.state_mu, h.prov_mu, h.tracker, false,
        [&]() { return h.installed_token != 0; },
        [&]() { h.installed_token = 0; },
        [&]() -> std::optional<int> {
          int tok = h.prov_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
          round3_started.store(true, std::memory_order_release);
          std::this_thread::sleep_for(std::chrono::milliseconds(60));
          return tok;
        },
        [&](int&& tok) { h.installed_token = tok; },
        [&]() -> int { return h.installed_token; });
  });
  while (!round3_started.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  std::thread t_force([&]() {
    forced_caller = idroid::anisette::run_era_provisioned(
        h.state_mu, h.prov_mu, h.tracker, true,
        [&]() { return h.installed_token != 0; },
        [&]() { h.installed_token = 0; },
        [&]() -> std::optional<int> {
          return h.prov_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
        },
        [&](int&& tok) { h.installed_token = tok; },
        [&]() -> int { return h.installed_token; });
  });
  t_old.join();
  t_force.join();
  CHECK(stale_caller == 0);
  CHECK(forced_caller == 4);

  // 4. Multi-threaded TSan stress across readers, provisioners, erasers, and external installs.
  std::atomic<bool> stop{false};
  std::vector<std::thread> stress;
  for (int i = 0; i < 6; ++i) {
    stress.emplace_back([&, i]() {
      for (int iter = 0; iter < 30; ++iter) {
        bool force = ((i + iter) % 5 == 0);
        (void)idroid::anisette::run_era_provisioned(
            h.state_mu, h.prov_mu, h.tracker, force,
            [&]() { return h.installed_token != 0; },
            [&]() { h.installed_token = 0; },
            [&]() -> std::optional<int> {
              std::this_thread::sleep_for(std::chrono::microseconds(200));
              return h.prov_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
            },
            [&](int&& tok) { h.installed_token = tok; },
            [&]() -> int { return h.installed_token; });
      }
    });
  }
  stress.emplace_back([&]() {
    for (int iter = 0; iter < 40; ++iter) {
      {
        std::lock_guard<std::mutex> lk(h.state_mu);
        if (iter % 2 == 0) {
          (void)h.tracker.invalidate();
          h.installed_token = 0;
        } else {
          h.installed_token = 9999 + iter;
          h.tracker.install_external();
        }
      }
      std::this_thread::sleep_for(std::chrono::microseconds(150));
    }
    stop.store(true, std::memory_order_release);
  });
  stress.emplace_back([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      std::lock_guard<std::mutex> lk(h.state_mu);
      (void)h.installed_token;
      (void)h.hits;
    }
  });
  for (auto& th : stress) th.join();
}

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    if (argc != 2) {
      std::fprintf(stderr, "usage: %s <scratch-dir>\n", argv[0]);
      return 2;
    }
    std::string base_dir = argv[1];
    test_gsa_xcode_provisioning_headers();
    test_upgrade_from_k90_3_invalidates_only_gsa_profile(base_dir);
    test_fresh_and_legacy_schema_clear_orphan_profiles(base_dir);
    test_off_lock_provisioning_concurrency_and_eras();
    return g_failures.load() == 0 ? 0 : 1;
  }
}
