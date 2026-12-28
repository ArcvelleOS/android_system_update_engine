// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <libsnapshot/cow_writer.h>

#include "update_engine/aosp/ota_addons.h"

namespace chromeos_update_engine::addons {
struct SnapshotTarget {
  std::string path;
  uint64_t size;
  std::vector<uint8_t> hash;
};

using CopyAddons = std::function<bool(const std::map<std::string, std::string>&,
                                      const StageImage&)>;
using OpenWriter = std::function<std::unique_ptr<android::snapshot::ICowWriter>(
    const std::string&)>;

// Call only after payload verification and postinstall, before FinishUpdate.
bool RestoreSnapshots(
    const std::map<std::string, SnapshotTarget>& targets,
    const std::string& work_dir,
    const CopyAddons& copy,
    const OpenWriter& open_writer,
    const std::function<bool()>& remap,
    uint64_t end_label,
    const Checkpoint& check = [] { return true; });
}  // namespace chromeos_update_engine::addons
