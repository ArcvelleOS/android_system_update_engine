// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace chromeos_update_engine {
class DynamicPartitionControlInterface;
struct InstallPlan;
}  // namespace chromeos_update_engine
namespace chromeos_update_engine::addons {
// Called by the worker between chunks. A false result requests cleanup.
using Checkpoint = std::function<bool()>;

bool RestoreAfterVerification(const InstallPlan& plan,
                              const std::string& required_apks,
                              DynamicPartitionControlInterface* control,
                              const Checkpoint& check);

using EditImage = std::function<bool(const std::string&)>;
using StageImage = std::function<bool(const std::string&, const EditImage&)>;

// Extra COW space by partition. An empty result indicates an invalid inventory.
std::map<std::string, uint64_t> EstimateCowGrowth(const std::string& root,
                                                  const std::string& required);

// Only used on opted-in vanilla A/B installations. The source is the mounted
// system, the destinations are unmounted, inactive ext4 images from the OTA.
bool Restore(
    const std::string& root,
    const std::map<std::string, std::string>& targets,
    const std::string& required_apks,
    const std::string& device,
    const std::string& sdk,
    const StageImage& stage = {},
    const Checkpoint& check = [] { return true; });
}  // namespace chromeos_update_engine::addons
