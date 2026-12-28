// SPDX-License-Identifier: Apache-2.0

#include "update_engine/aosp/ota_addons.h"

#include <fcntl.h>
#include <cstring>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

#include <android-base/properties.h>
#include <android-base/unique_fd.h>
#include <base/logging.h>
#include <libavb/libavb.h>

#include "update_engine/aosp/ota_addon_snapshots.h"
#include "update_engine/common/constants.h"
#include "update_engine/common/dynamic_partition_control_interface.h"
#include "update_engine/common/utils.h"
#include "update_engine/payload_consumer/install_plan.h"

namespace chromeos_update_engine::addons {
namespace {
using android::base::GetProperty;

// Only support products already configured to accept recovery add-ons.
// Never change AVB flags, metadata, rollback indexes or verification policy.
bool SupportsAddons(const std::string& vbmeta) {
  android::base::unique_fd fd(open(vbmeta.c_str(), O_RDONLY | O_CLOEXEC));
  AvbVBMetaImageHeader raw{}, header{};
  if (fd.get() < 0 ||
      pread(fd.get(), &raw, sizeof(raw), 0) !=
          static_cast<ssize_t>(sizeof(raw)) ||
      memcmp(raw.magic, AVB_MAGIC, AVB_MAGIC_LEN) != 0)
    return false;
  avb_vbmeta_image_header_to_host_byte_order(&raw, &header);
  return header.flags == (AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED |
                          AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED);
}
}  // namespace

bool RestoreAfterVerification(const InstallPlan& plan,
                              const std::string& required,
                              DynamicPartitionControlInterface* control,
                              const Checkpoint& check) {
  if (!check())
    return false;
  const auto variant = GetProperty("ro.aospa.build.variant", "");
  if (GetProperty("ro.aospa.ota.addons", "") != "1" ||
      GetProperty("ro.aospa.build.flavor", "") != "vanilla" ||
      (variant != "official" && variant != "stable") ||
      GetProperty("ro.boot.verifiedbootstate", "") != "orange" ||
      !plan.hash_checks_mandatory || plan.spl_downgrade ||
      plan.powerwash_required || !plan.switch_slot_on_reboot ||
      !plan.run_post_install || plan.source_slot > 1 || plan.target_slot > 1 ||
      plan.source_slot == plan.target_slot ||
      !plan.untouched_dynamic_partitions.empty() || plan.payloads.size() != 1 ||
      plan.payloads.front().type != InstallPayloadType::kFull) {
    LOG(ERROR) << "Add-ons require a full, same-version vanilla A/B update";
    return false;
  }

  const bool vabc = control->UpdateUsesSnapshotCompression();
  std::map<std::string, SnapshotTarget> snapshots;
  std::map<std::string, std::string> targets;
  bool supported = false;
  std::set<dev_t> devices;
  for (const auto& part : plan.partitions) {
    if (part.name != "system" && part.name != "system_ext" &&
        part.name != "product" && part.name != "vbmeta")
      continue;
    const auto& path = part.readonly_target_path;
    if (part.target_hash.size() != 32 || path.empty())
      return false;
    if (vabc && part.name != "vbmeta") {
      if (!part.target_path.empty() ||
          !control->IsDynamicPartition(part.name, plan.target_slot) ||
          path != "/dev/block/mapper/" + part.name +
                      (plan.target_slot == 0 ? "_a" : "_b"))
        return false;
      snapshots.emplace(
          part.name, SnapshotTarget{path, part.target_size, part.target_hash});
    } else if (part.target_path != path) {
      return false;
    }
    if (part.name == "vbmeta") {
      supported = SupportsAddons(part.target_path);
      continue;
    }
    struct stat target{};
    if (stat(path.c_str(), &target) || !S_ISBLK(target.st_mode) ||
        !devices.insert(target.st_rdev).second ||
        !targets.emplace(part.name, path).second)
      return false;
  }
  if (!supported || targets.size() != 3)
    return false;
  for (const auto& [part, path] : targets) {
    struct stat live{};
    if (stat(("/" + part).c_str(), &live) || devices.count(live.st_dev))
      return false;
  }

  if (vabc) {
    return snapshots.size() == 3 &&
           RestoreSnapshots(
               snapshots,
               "/data/misc/update_engine",
               [&](const auto& images, const StageImage& stage) {
                 return Restore("",
                                images,
                                required,
                                GetProperty("ro.aospa.device", ""),
                                GetProperty("ro.build.version.sdk", ""),
                                stage,
                                check);
               },
               [control](const auto& name) {
                 return control->OpenCowWriter(
                     name, std::nullopt, std::nullopt);
               },
               [control] { return control->MapAllPartitions(); },
               kEndOfInstallLabel,
               check);
  }

  // The verifier and postinstall leave target devices read-only. Only open
  // inactive, unmounted targets for the copy, then reseal them on every exit.
  bool ok = true;
  for (const auto& entry : targets) {
    if (!check() || !utils::SetBlockDeviceReadOnly(entry.second, false)) {
      ok = false;
      break;
    }
  }
  if (ok)
    ok = Restore("",
                 targets,
                 required,
                 GetProperty("ro.aospa.device", ""),
                 GetProperty("ro.build.version.sdk", ""),
                 {},
                 check);
  for (const auto& entry : targets) {
    if (!utils::SetBlockDeviceReadOnly(entry.second, true))
      ok = false;
  }
  return ok;
}
}  // namespace chromeos_update_engine::addons
