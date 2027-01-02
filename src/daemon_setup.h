// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bootstrap setup and symlink/FIFO-safe file helpers for world-writable <jbroot>/tmp
// and atomic state persistence. Compatible with both C11 (selftest.m) and C++20.
#pragma once

#include "jbroot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Opens an append-only log file at `abs_path` without following symlinks or blocking on a
// planted FIFO. Only regular files are accepted.
static inline int idroid_open_regular_log_fd(const char *abs_path, mode_t mode) {
  if (!abs_path || !abs_path[0]) return -1;
  const int fd = open(abs_path,
                      O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                      mode);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }
  const int fl = fcntl(fd, F_GETFL);
  if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
    (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
  }
  (void)fchmod(fd, mode);
  return fd;
}

static inline FILE *idroid_open_log_at(const char *abs_path, mode_t mode) {
  const int fd = idroid_open_regular_log_fd(abs_path, mode);
  if (fd < 0) return NULL;
  FILE *fp = fdopen(fd, "a");
  if (!fp) close(fd);
  return fp;
}

static inline FILE *idroid_open_log(const char *relative) {
  return idroid_open_log_at(idroid_jbpath(relative), 0644);
}

static inline void idroid_append_rotating_log(const char *path, const char *backup_path,
                                              mode_t mode, long max_bytes,
                                              const char *data, size_t len) {
  if (!path || !data || len == 0) return;
  int fd = idroid_open_regular_log_fd(path, mode);
  if (fd < 0) return;
  struct stat st;
  if (backup_path && max_bytes > 0 && fstat(fd, &st) == 0 && st.st_size >= max_bytes) {
    close(fd);
    (void)rename(path, backup_path);
    fd = idroid_open_regular_log_fd(path, mode);
    if (fd < 0) return;
  }
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, data + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(fd);
}

// Safely writes a cache blob inside a world-writable directory (<jbroot>/tmp) without
// following symlinks, blocking on FIFOs, or truncating hardlink targets.
static inline int idroid_write_tmp_cache_file(const char *path, const void *data,
                                              size_t len, mode_t mode) {
  if (!path || !path[0] || (!data && len > 0)) return -1;
  struct stat lst;
  if (lstat(path, &lst) == 0) {
    if (S_ISDIR(lst.st_mode)) return -1;
    if (unlink(path) != 0 && errno != ENOENT) return -1;
  }
  const int fd = open(path,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                      mode);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
    close(fd);
    (void)unlink(path);
    return -1;
  }
  (void)fchmod(fd, mode);
  const unsigned char *p = (const unsigned char *)data;
  size_t rem = len;
  while (rem > 0) {
    ssize_t w = write(fd, p, rem);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      (void)unlink(path);
      return -1;
    }
    p += (size_t)w;
    rem -= (size_t)w;
  }
  close(fd);
  return 0;
}

// Safely reads a regular cache file from <jbroot>/tmp using a single O_NOFOLLOW|O_NONBLOCK
// descriptor so no TOCTOU window exists between stat and open. Caller frees *out_buf.
static inline int idroid_read_tmp_cache_file(const char *path, size_t max_len,
                                             void **out_buf, size_t *out_len) {
  if (!path || !out_buf || !out_len || max_len == 0) return -1;
  *out_buf = NULL;
  *out_len = 0;
  const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (uint64_t)st.st_size > (uint64_t)max_len) {
    close(fd);
    return -1;
  }
  const size_t want = (size_t)st.st_size;
  unsigned char *buf = (unsigned char *)malloc(want);
  if (!buf) {
    close(fd);
    return -1;
  }
  size_t off = 0;
  while (off < want) {
    ssize_t r = read(fd, buf + off, want - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) {
      free(buf);
      close(fd);
      return -1;
    }
    off += (size_t)r;
  }
  close(fd);
  *out_buf = buf;
  *out_len = want;
  return 0;
}

static inline int idroid_write_file_atomic_c(const char *path, const void *data, size_t len) {
  if (!path || !path[0] || (!data && len > 0)) return -1;
  const size_t plen = strlen(path);
  char *tmp = (char *)malloc(plen + 5);
  if (!tmp) return -1;
  memcpy(tmp, path, plen);
  memcpy(tmp + plen, ".tmp", 5);
  const int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    free(tmp);
    return -1;
  }
  (void)fchmod(fd, 0600);
  const unsigned char *p = (const unsigned char *)data;
  size_t rem = len;
  while (rem > 0) {
    ssize_t w = write(fd, p, rem);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      (void)unlink(tmp);
      free(tmp);
      return -1;
    }
    p += (size_t)w;
    rem -= (size_t)w;
  }
  (void)fsync(fd);
  close(fd);
  const int rc = rename(tmp, path);
  if (rc != 0) (void)unlink(tmp);
  free(tmp);
  return rc == 0 ? 0 : -1;
}

// Makes the directories the daemons write to and redirects stderr/stdout when detached.
static inline void idroid_daemon_setup(const char *name) {
  const char *tmp = idroid_jbpath("/tmp");
  if (mkdir(tmp, 01777) == 0) chmod(tmp, 01777);  // mkdir applies the umask
  mkdir(idroid_jbpath("/var"), 0755);
  mkdir(idroid_jbpath("/var/db"), 0755);

  struct stat null_st, err_st;
  if (stat("/dev/null", &null_st) != 0) return;
  if (fstat(STDERR_FILENO, &err_st) == 0 &&
      !(S_ISCHR(err_st.st_mode) && err_st.st_rdev == null_st.st_rdev)) {
    return;  // a terminal, a pipe or a file: someone reads it
  }
  char relative[96];
  snprintf(relative, sizeof(relative), "/tmp/%s-stderr.log", name);
  const int fd = idroid_open_regular_log_fd(idroid_jbpath(relative), 0644);
  if (fd < 0) return;
  dup2(fd, STDOUT_FILENO);
  dup2(fd, STDERR_FILENO);
  if (fd > STDERR_FILENO) close(fd);
}
