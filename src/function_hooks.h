// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <stdbool.h>

// True for the FairPlay Mach/XPC services whose daemon is unavailable on this port
// (com.apple.fairplayd, com.apple.fairplayd.*, com.apple.fpsd, com.apple.fpsd.*). Exact
// prefix matching keeps com.apple.fairplaydeviceidentityd, which is a different daemon
// that exists on iOS 26.6.2, out of the short-circuit.
bool is_fairplay_service_name(const char *name);

// Installs the C function hooks `process` needs. Returns how many were installed, 0 when it
// needs none, or -1 when ElleKit's MSHookFunction is missing.
int install_function_hooks(const char *process);
