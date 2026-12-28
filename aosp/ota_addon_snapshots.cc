// SPDX-License-Identifier: Apache-2.0

#include "update_engine/aosp/ota_addon_snapshots.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/unique_fd.h>
#include <openssl/sha.h>

namespace chromeos_update_engine::addons {
namespace {
using android::base::unique_fd;

constexpr size_t kBlockSize = 4096;
constexpr size_t kBufferSize = 256 * 1024;

struct Scratch {
  unique_fd fd;
  std::vector<uint8_t> digest;
};

// Hash the same bytes we copy. Never reopen a named temporary file.
template <typename Sink>
bool Stream(int fd,
            uint64_t size,
            std::vector<uint8_t>* digest,
            const Checkpoint& check,
            Sink sink) {
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  std::vector<uint8_t> buf(kBufferSize);
  for (uint64_t off = 0; off < size; off += kBufferSize) {
    if (!check())
      return false;
    size_t n = std::min<uint64_t>(buf.size(), size - off);
    if (!android::base::ReadFullyAtOffset(fd, buf.data(), n, off))
      return false;
    SHA256_Update(&ctx, buf.data(), n);
    if (!sink(off, buf.data(), n))
      return false;
  }
  digest->resize(SHA256_DIGEST_LENGTH);
  SHA256_Final(digest->data(), &ctx);
  return true;
}

bool Zero(const uint8_t* data, size_t len) {
  return std::all_of(data, data + len, [](uint8_t b) { return b == 0; });
}

bool Stage(const SnapshotTarget& target,
           std::string path,
           Scratch* image,
           const Checkpoint& check) {
  unique_fd src(open(target.path.c_str(), O_RDONLY | O_CLOEXEC));
  if (src.get() < 0)
    return false;

  path += "/addon-XXXXXX";
  image->fd.reset(mkostemp(path.data(), O_CLOEXEC));
  if (image->fd.get() < 0 || unlink(path.c_str()) != 0 ||
      ftruncate(image->fd.get(), target.size) != 0)
    return false;

  auto copy = [&](uint64_t off, const uint8_t* data, size_t n) {
    return Zero(data, n) ||
           android::base::WriteFullyAtOffset(image->fd.get(), data, n, off);
  };
  return Stream(src.get(), target.size, &image->digest, check, copy) &&
         image->digest == target.hash;
}

bool Digest(int fd,
            uint64_t size,
            std::vector<uint8_t>* out,
            const Checkpoint& check) {
  return Stream(fd, size, out, check, [](uint64_t, const uint8_t*, size_t) {
    return true;
  });
}

// Open a fresh COW only after all files have been copied and flushed. Appending
// operations for blocks already in the payload would make the merge ambiguous.
bool Replace(android::snapshot::ICowWriter* writer,
             const Scratch& image,
             uint64_t size,
             uint64_t end_label,
             const Checkpoint& check) {
  if (!writer || writer->GetBlockSize() != kBlockSize ||
      writer->GetMaxBlocks() != size / kBlockSize)
    return false;
  auto write = [&](uint64_t off, const uint8_t* data, size_t n) {
    if (Zero(data, n))
      return writer->AddZeroBlocks(off / kBlockSize, n / kBlockSize);
    return writer->AddRawBlocks(off / kBlockSize, data, n);
  };
  std::vector<uint8_t> digest;
  if (!Stream(image.fd.get(), size, &digest, check, write) ||
      digest != image.digest || !check() || !writer->AddLabel(end_label) ||
      !writer->Finalize())
    return false;
  // Use the same merge-order validation as VABCPartitionWriter.
  auto reader = writer->OpenReader();
  return reader && reader->VerifyMergeOps();
}
}  // namespace

bool RestoreSnapshots(const std::map<std::string, SnapshotTarget>& targets,
                      const std::string& work_dir,
                      const CopyAddons& copy,
                      const OpenWriter& open_writer,
                      const std::function<bool()>& remap,
                      uint64_t end_label,
                      const Checkpoint& check) {
  std::map<std::string, std::string> paths;
  std::map<std::string, std::vector<uint8_t>> expected;
  for (const auto& [name, target] : targets) {
    if (!target.size || target.size % kBlockSize ||
        target.size > (16ULL << 30) ||
        target.hash.size() != SHA256_DIGEST_LENGTH)
      return false;
    paths[name] = target.path;
    expected[name] = target.hash;
  }

  // Only one temporary image exists at a time. Unchanged partitions
  // retain their original snapshots and signed readback digests.
  bool changed = false;
  auto stage = [&](const std::string& name, const EditImage& edit) {
    auto entry = targets.find(name);
    if (entry == targets.end())
      return false;
    const auto& target = entry->second;
    Scratch image;
    if (!Stage(target, work_dir, &image, check)) {
      LOG(ERROR) << "Cannot stage verified add-on target " << name;
      return false;
    }
    struct stat st{};
    if (!check() || !edit("/proc/self/fd/" + std::to_string(image.fd.get())) ||
        fsync(image.fd.get()) || fstat(image.fd.get(), &st) ||
        static_cast<uint64_t>(st.st_size) != target.size ||
        !Digest(image.fd.get(), target.size, &image.digest, check))
      return false;
    if (image.digest == target.hash)
      return true;
    if (!check())
      return false;
    if (!Replace(
            open_writer(name).get(), image, target.size, end_label, check)) {
      LOG(ERROR) << "Cannot finalize add-on snapshot " << name;
      return false;
    }
    expected[name] = image.digest;
    changed = true;
    return true;
  };
  if (!copy(paths, stage) || !check() || (changed && !remap()))
    return false;

  // Reopen the logical partitions through snapuserd, including those for
  // which the original payload was retained. A failure blocks activation.
  for (const auto& [name, target] : targets) {
    unique_fd src(open(target.path.c_str(), O_RDONLY | O_CLOEXEC));
    std::vector<uint8_t> actual;
    if (src.get() < 0 || !Digest(src.get(), target.size, &actual, check) ||
        actual != expected.at(name)) {
      LOG(ERROR) << "Add-on snapshot readback failed for " << name;
      return false;
    }
  }
  return true;
}
}  // namespace chromeos_update_engine::addons
