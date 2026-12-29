// SPDX-License-Identifier: Apache-2.0

#include "ota_addons.h"

#include <dirent.h>
#include <openssl/sha.h>
#include <climits>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

#include <ext2fs/ext2fs.h>

#ifdef __ANDROID__
#include <android-base/logging.h>
#include <private/android_filesystem_config.h>
#define ADDON_ERROR(msg) LOG(ERROR) << "OTA add-ons: " << msg
#else
#include <iostream>
#define ADDON_ERROR(msg) std::cerr << "OTA add-ons: " << msg << std::endl
#endif

namespace chromeos_update_engine::addons {
namespace {
using std::map;
using std::string;
using std::vector;

constexpr size_t kListLimit = 256 * 1024;
constexpr size_t kFileLimit = 2048;
constexpr uint64_t kSizeLimit = 3ULL << 30;

struct File {
  string source;
  string label;
  uint64_t size;
  bool nik_module = false;
  bool keep_rom_file = false;
};

bool Ends(const string& s, const string& suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool Component(const string& s) {
  return !s.empty() && s.size() <= 255 && s.front() != '.' &&
         s.find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+."
             "-") == string::npos;
}

vector<string> Split(const string& s, char sep) {
  std::istringstream input(s);
  vector<string> result;
  string field;
  while (std::getline(input, field, sep))
    result.push_back(field);
  return result;
}

// The module's APK must accompany its record. Only known package pairs can
// displace an app in the new ROM. Never use a script as a list of commands.
struct NikModule {
  const char* priority;
  const char* apk;
  const char* replaces;
};
const map<string, NikModule> kNikModules = {
    {"AICore",
     {"09",
      "priv-app/AICorePrebuilt-aicore_20260302.01_RC00/"
      "AICorePrebuilt-aicore_20260302.01_RC00.apk",
      "AICorePrebuilt AICorePrebuilt-aicore_20240509.01_RC02 "
      "AICorePrebuilt-aicore_20250130.00_RC01"}},
    {"AndroidAuto",
     {"09",
      "priv-app/AndroidAutoStubPrebuilt/AndroidAutoStubPrebuilt.apk",
      ""}},
    {"AndroidDevicePolicy",
     {"09",
      "app/DevicePolicyPrebuilt-v10572820/DevicePolicyPrebuilt-v10572820.apk",
      ""}},
    {"AssistantGo", {"09", "priv-app/AssistantGo/AssistantGo.apk", ""}},
    {"CarrierServices",
     {"09", "priv-app/CarrierServices/CarrierServices.apk", ""}},
    {"DeviceHealthServices",
     {"09", "priv-app/TurboPrebuilt/TurboPrebuilt.apk", "TurboPrebuilt"}},
    {"DevicePersonalizationServices",
     {"09",
      "priv-app/DevicePersonalizationAiAiPrebuiltPixel2026/"
      "DevicePersonalizationAiAiPrebuiltPixel2026.apk",
      ""}},
    {"DeviceSetup",
     {"09",
      "priv-app/OTAConfigNoZeroTouchPrebuilt/OTAConfigNoZeroTouchPrebuilt.apk",
      ""}},
    {"DigitalWellbeing",
     {"09", "priv-app/WellbeingPrebuilt/WellbeingPrebuilt.apk", ""}},
    {"DocumentsUIGoogle",
     {"09", "priv-app/DocumentsUIGoogle/DocumentsUIGoogle.apk", "DocumentsUI"}},
    {"Drive", {"09", "app/Drive/Drive.apk", ""}},
    {"EmojiWallpaper",
     {"09",
      "app/WallpaperEmojiPrebuilt-p26-foldable-wallpaper/"
      "WallpaperEmojiPrebuilt-p26-foldable-wallpaper.apk",
      ""}},
    {"GBoard",
     {"09",
      "app/LatinIMEGooglePrebuilt/LatinIMEGooglePrebuilt.apk",
      "LatinIME"}},
    {"GalleryGo", {"09", "app/GalleryGo/GalleryGo.apk", ""}},
    {"Gemini", {"09", "priv-app/GeminiShell_227/GeminiShell_227.apk", ""}},
    {"Gmail",
     {"09",
      "app/PrebuiltGmail/PrebuiltGmail.apk",
      "Email PrebuiltEmailGoogle"}},
    {"GmailGo", {"09", "app/GmailGo/GmailGo.apk", ""}},
    {"GmsCore",
     {"05",
      "priv-app/PrebuiltGmsCoreVic/PrebuiltGmsCoreVic.apk",
      "PrebuiltGmsCoreQt PrebuiltGmsCoreRvc GmsCore"}},
    {"GoogleCalculator",
     {"09",
      "app/CalculatorGooglePrebuilt_85011599/"
      "CalculatorGooglePrebuilt_85011599.apk",
      "ExactCalculator MotoCalculator RevengeOSCalculator"}},
    {"GoogleCalendar",
     {"09",
      "app/CalendarGooglePrebuilt/CalendarGooglePrebuilt.apk",
      "Calendar Etar SimpleCalendar"}},
    {"GoogleCalendarSyncAdapter",
     {"05", "app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk", ""}},
    {"GoogleChrome",
     {"09",
      "app/Chrome-Stub/Chrome-Stub.apk",
      "Bolt Browser Browser2 BrowserIntl BrowserProviderProxy Chromium "
      "DuckDuckGo Fluxion Gello Jelly PA_Browser PABrowser YuBrowser BLUOpera "
      "BLUOperaPreinstall ViaBrowser Duckduckgo"}},
    {"GoogleClock",
     {"09",
      "priv-app/PrebuiltDeskClockGoogle_76060331/"
      "PrebuiltDeskClockGoogle_76060331.apk",
      "DeskClock"}},
    {"GoogleContacts",
     {"09", "app/GoogleContacts/GoogleContacts.apk", "Contacts"}},
    {"GoogleContactsSyncAdapter",
     {"05", "app/GoogleContactsSyncAdapter/GoogleContactsSyncAdapter.apk", ""}},
    {"GoogleDialer",
     {"09", "priv-app/GoogleDialer/GoogleDialer.apk", "Dialer"}},
    {"GoogleFeedback",
     {"09", "priv-app/GoogleFeedback/GoogleFeedback.apk", ""}},
    {"GoogleFiles", {"09", "priv-app/FilesPrebuilt/FilesPrebuilt.apk", ""}},
    {"GoogleGo", {"09", "priv-app/GoogleGo/GoogleGo.apk", ""}},
    {"GoogleKeep",
     {"09", "app/GoogleKeepPrebuilt/GoogleKeepPrebuilt.apk", "Notepad"}},
    {"GoogleLocationHistory",
     {"09", "app/LocationHistoryPrebuilt/LocationHistoryPrebuilt.apk", ""}},
    {"GoogleMaps", {"09", "app/Maps/Maps.apk", "Maps"}},
    {"GoogleMessages",
     {"09",
      "priv-app/PrebuiltBugle/PrebuiltBugle.apk",
      "RevengeMessages messaging Messaging QKSMS Mms"}},
    {"GooglePartnerSetup",
     {"09", "priv-app/PartnerSetupPrebuilt/PartnerSetupPrebuilt.apk", ""}},
    {"GooglePhotos",
     {"09",
      "app/Photos/Photos.apk",
      "Gallery SimpleGallery Gallery2 MotGallery MediaShortcuts FineOSGallery "
      "GalleryX MiuiGallery SnapdragonGallery DotGallery Glimpse"}},
    {"GooglePlayStore", {"05", "priv-app/Phonesky/Phonesky.apk", ""}},
    {"GoogleRecorder",
     {"09",
      "priv-app/RecorderPrebuilt_847964105/RecorderPrebuilt_847964105.apk",
      "Recorder QtiSoundRecorder"}},
    {"GoogleRestore",
     {"07",
      "priv-app/GoogleRestorePrebuilt-v1054408/"
      "GoogleRestorePrebuilt-v1054408.apk",
      "Seedvault"}},
    {"GoogleRestorePixel",
     {"07",
      "priv-app/GoogleRestorePrebuilt-v1054408/"
      "GoogleRestorePrebuilt-v1054408.apk",
      "Seedvault"}},
    {"GoogleServicesFramework",
     {"05",
      "priv-app/GoogleServicesFramework/GoogleServicesFramework.apk",
      ""}},
    {"GoogleSounds",
     {"09",
      "app/SoundPickerPrebuilt_3.4/SoundPickerPrebuilt_3.4.apk",
      "SoundPicker"}},
    {"GoogleTTS", {"09", "app/GoogleTTS/GoogleTTS.apk", "PicoTts"}},
    {"GoogleWallpaper",
     {"09",
      "priv-app/WallpaperPickerGoogleRelease/WallpaperPickerGoogleRelease.apk",
      "Wallpapers ThemePicker"}},
    {"MapsGo", {"09", "app/MapsGo/MapsGo.apk", ""}},
    {"MarkupGoogle", {"09", "app/MarkupGoogle_v2/MarkupGoogle_v2.apk", ""}},
    {"NavigationGo", {"09", "app/NavigationGo/NavigationGo.apk", ""}},
    {"PixelLauncher",
     {"09",
      "priv-app/NexusLauncherRelease/NexusLauncherRelease.apk",
      "TrebuchetQuickStep Launcher3QuickStep ArrowLauncher Lawnchair"}},
    {"PixelSetupWizard",
     {"07",
      "priv-app/SetupWizardPixelPrebuilt_cd1a/"
      "SetupWizardPixelPrebuilt_cd1a.apk",
      "Provision SetupWizard LineageSetupWizard"}},
    {"PixelThemes",
     {"09", "app/PixelThemesStub2026/PixelThemesStub2026.apk", ""}},
    {"PixelWeather",
     {"09",
      "priv-app/WeatherPixelPrebuilt_10008663/"
      "WeatherPixelPrebuilt_10008663.apk",
      ""}},
    {"PlayGames", {"09", "app/PlayGames/PlayGames.apk", ""}},
    {"PrivateComputeServices",
     {"09",
      "priv-app/DeviceIntelligenceNetworkPrebuiltAstrea/"
      "DeviceIntelligenceNetworkPrebuiltAstrea.apk",
      ""}},
    {"QuickAccessWallet",
     {"09",
      "priv-app/QuickAccessWallet/QuickAccessWallet.apk",
      "QuickAccessWallet"}},
    {"SettingsServices",
     {"09",
      "priv-app/SettingsIntelligenceGooglePrebuilt/"
      "SettingsIntelligenceGooglePrebuilt.apk",
      ""}},
    {"SetupWizard",
     {"07",
      "priv-app/SetupWizardPrebuilt_cd1a/SetupWizardPrebuilt_cd1a.apk",
      "Provision SetupWizard LineageSetupWizard"}},
    {"SetupWizardPixel",
     {"07",
      "priv-app/SetupWizardPrebuilt_cd1a/SetupWizardPrebuilt_cd1a.apk",
      "Provision SetupWizard LineageSetupWizard"}},
    {"StorageManager",
     {"09",
      "priv-app/StorageManagerGoogle/StorageManagerGoogle.apk",
      "StorageManager"}},
    {"TrichromeLibrary",
     {"09", "app/TrichromeLibrary-Stub/TrichromeLibrary-Stub.apk", ""}},
    {"Velvet", {"09", "priv-app/Velvet/Velvet.apk", ""}},
    {"WebViewGoogle",
     {"09", "app/WebViewGoogle-Stub/WebViewGoogle-Stub.apk", "webview"}},
};

bool NikProperty(const string& module, const string& value) {
  // A completed setup must keep its own provider, permissions and state.
  // Retain installer metadata, never replay it against the new build.prop.
  static const map<string, std::set<string>> known = {
      {"GBoard",
       {
           "ro.com.google.ime.theme_id=5",
           "ro.com.google.ime.kb_pad_port_b=8",
           "ro.com.google.ime.height_ratio=1.025",
           "ro.com.google.ime.system_lm_dir=/product/usr/share/ime/google/"
           "d3_lms",
           "ro.com.google.ime.system_lm_dir=/system/usr/share/ime/google/"
           "d3_lms",
           "ro.com.google.ime.system_lm_dir=/system_ext/usr/share/ime/google/"
           "d3_lms",
       }},
      {"Velvet",
       {
           "ro.opa.eligible_device=true",
       }},
      {"SetupWizard",
       {
           "setupwizard.feature.baseline_setupwizard_enabled=true",
           "ro.setupwizard.enterprise_mode=1",
           "ro.setupwizard.rotation_locked=true",
           "setupwizard.enable_assist_gesture_training=true",
           "setupwizard.theme=glif_v3_light",
           "setupwizard.feature.skip_button_use_mobile_data.carrier1839=true",
           "setupwizard.feature.show_pai_screen_in_main_flow.carrier1839=false",
           "setupwizard.feature.show_pixel_tos=false",
           "setupwizard.feature.show_digital_warranty=true",
           "ro.setupwizard.esim_cid_ignore=00000001",
           "setupwizard.feature.show_support_link_in_deferred_setup=false",
           "setupwizard.feature.enable_wifi_tracker=true",
           "setupwizard.feature.day_night_mode_enabled=true",
           "setupwizard.feature.portal_notification=true",
           "setupwizard.feature.lifecycle_refactoring=true",
           "setupwizard.feature.notification_refactoring=true",
       }},
      {"SetupWizardPixel",
       {
           "ro.setupwizard.mode=OPTIONAL",
           "ro.setupwizard.enterprise_mode=1",
           "setupwizard.theme=glif_expressive",
           "setupwizard.feature.baseline_setupwizard_enabled=true",
           "setupwizard.feature.enable_wifi_tracker=true",
           "setupwizard.feature.day_night_mode_enabled=true",
           "setupwizard.feature.portal_notification=true",
           "setupwizard.feature.lifecycle_refactoring=true",
           "setupwizard.feature.notification_refactoring=true",
           "setupwizard.feature.enable_delightful_setup=true",
           "setupwizard.feature.default_locale_enhancement_enabled=true",
           "setupwizard.feature.locale_agnostic_enabled=true",
           "setupwizard.feature.show_pixel_tos=false",
           "setupwizard.feature.show_digital_warranty=false",
           "setupwizard.feature.enable_setup_companion=false",
       }},
  };
  auto it = known.find(module);
  return it != known.end() && it->second.count(value);
}

bool NikResource(const string& module, const string& part, const string& path) {
  static const map<string, std::set<string>> resources = {
      {"DevicePersonalizationServices",
       {
           "etc/textclassifier/actions_suggestions.universal.model",
           "etc/textclassifier/lang_id.model",
           "etc/textclassifier/textclassifier.en.model",
           "etc/textclassifier/textclassifier.universal.model",
       }},
      {"GBoard",
       {
           "usr/share/ime/google/d3_lms/ko_2018030706.zip",
           "usr/share/ime/google/d3_lms/mozc.data",
           "usr/share/ime/google/d3_lms/zh_CN_2018030706.zip",
           "usr/srec/en-US/SODA_punctuation_config.pb",
           "usr/srec/en-US/SODA_punctuation_model.tflite",
           "usr/srec/en-US/acousticmodel/"
           "MARBLE_DICTATION_EP.endpointer_portable_lstm_mean_stddev",
           "usr/srec/en-US/acousticmodel/"
           "MARBLE_DICTATION_EP.endpointer_portable_lstm_model",
           "usr/srec/en-US/acousticmodel/"
           "MARBLE_VOICE_ACTIONS_EP.endpointer_portable_lstm_mean_stddev",
           "usr/srec/en-US/acousticmodel/"
           "MARBLE_VOICE_ACTIONS_EP.endpointer_portable_lstm_model",
           "usr/srec/en-US/config.pumpkin",
           "usr/srec/en-US/configs/ONDEVICE_MEDIUM_CONTINUOUS.config",
           "usr/srec/en-US/configs/ONDEVICE_MEDIUM_SHORT.config",
           "usr/srec/en-US/configs/ONDEVICE_MEDIUM_SHORT_compiler.config",
           "usr/srec/en-US/context_prebuilt/apps.txt",
           "usr/srec/en-US/context_prebuilt/contacts.txt",
           "usr/srec/en-US/context_prebuilt/"
           "en-US_android-auto_car_automation.action.union_STD_FST.fst",
           "usr/srec/en-US/context_prebuilt/"
           "en-US_android-auto_manual_fixes_STD_FST.fst",
           "usr/srec/en-US/context_prebuilt/"
           "en-US_android-auto_top_radio_station_frequencies_STD_FST.fst",
           "usr/srec/en-US/context_prebuilt/songs.txt",
           "usr/srec/en-US/denorm/embedded_class_denorm.mfar",
           "usr/srec/en-US/denorm/embedded_covid_19.mfar",
           "usr/srec/en-US/denorm/embedded_fix_ampm.mfar",
           "usr/srec/en-US/denorm/embedded_normalizer.mfar",
           "usr/srec/en-US/denorm/"
           "embedded_replace_annotated_punct_words_dash.mfar",
           "usr/srec/en-US/denorm/porn_normalizer_on_device.mfar",
           "usr/srec/en-US/endtoendmodel/"
           "marble_rnnt_dictation_frontend_params.mean_stddev",
           "usr/srec/en-US/endtoendmodel/"
           "marble_rnnt_model-encoder.part_0.tflite",
           "usr/srec/en-US/endtoendmodel/"
           "marble_rnnt_model-encoder.part_1.tflite",
           "usr/srec/en-US/endtoendmodel/marble_rnnt_model-rnnt.decoder.tflite",
           "usr/srec/en-US/endtoendmodel/marble_rnnt_model-rnnt.joint.tflite",
           "usr/srec/en-US/endtoendmodel/marble_rnnt_model.syms.compact",
           "usr/srec/en-US/endtoendmodel/marble_rnnt_model.word_classifier",
           "usr/srec/en-US/endtoendmodel/marble_rnnt_model.wpm.portable",
           "usr/srec/en-US/endtoendmodel/"
           "marble_rnnt_voice_actions_frontend_params.mean_stddev",
           "usr/srec/en-US/g2p",
           "usr/srec/en-US/g2p.syms",
           "usr/srec/en-US/g2p_phonemes.syms",
           "usr/srec/en-US/hotword.data",
           "usr/srec/en-US/metadata",
           "usr/srec/en-US/monastery_config.pumpkin",
           "usr/srec/en-US/offline_action_data.pb",
           "usr/srec/en-US/pumpkin.mmap",
           "usr/srec/en-US/semantics.pumpkin",
           "usr/srec/en-US/voice_match/MARBLE_speakerid.tflite",
       }},
      {"GoogleChrome",
       {
           "app/Chrome/Chrome.apk.gz",
       }},
      {"TrichromeLibrary",
       {
           "app/TrichromeLibrary/TrichromeLibrary.apk.gz",
       }},
      {"WebViewGoogle",
       {
           "app/WebViewGoogle/WebViewGoogle.apk.gz",
       }},
  };
  if (module == "DevicePersonalizationServices" && part != "system")
    return false;
  auto it = resources.find(module);
  return it != resources.end() && it->second.count(path);
}

using Replacements = map<string, std::set<string>>;

string NikModuleName(const string& name) {
  if (name.size() < 10 || name[2] != '-' || !Ends(name, ".sh"))
    return {};
  auto dash = name.find_first_not_of("0123456789", 3);
  if (dash == string::npos || dash < 5 || name[dash] != '-')
    return {};
  auto module = name.substr(dash + 1, name.size() - dash - 4);
  auto found = kNikModules.find(module);
  if (found == kNikModules.end())
    return {};
  auto priority = name.substr(0, 2);
  if (priority == found->second.priority ||
      (priority == "09" &&
       (module == "GoogleServicesFramework" || module == "GooglePlayStore")) ||
      (priority == "10" && string(found->second.priority) == "05"))
    return module;
  return {};
}

constexpr const char* kLegacyGms[] = {
    "PrebuiltGmsCoreQt", "PrebuiltGmsCoreRvc", "GmsCore"};

bool NikList(const string& data, const string& fn, vector<string>* items) {
  const string start = "\n" + fn + "() {\ncat <<EOF\n";
  auto offset = data.find(start);
  if (offset == string::npos || data.find(start, offset + 1) != string::npos)
    return false;
  offset += start.size();
  auto end = data.find("\nEOF\n}", offset - 1);
  if (end == string::npos)
    return false;
  if (end + 1 != offset)
    *items = Split(data.substr(offset, end - offset), '\n');
  return items->size() <= kFileLimit;
}

bool KnownScript(const string& name,
                 const string& data,
                 const string& module,
                 bool* check_legacy,
                 Replacements* replacements) {
  if (name == "30-gapps.sh" || name == "70-fakegapps.sh" ||
      name == "00-1-microg.sh")
    return true;
  if (module.empty() ||
      data.find("Addon.d script created from AFZC tool") == string::npos)
    return false;
  auto names = Split(kNikModules.at(module).replaces, ' ');
  auto known = [&](const string& folder) {
    return Component(folder) &&
           std::find(names.begin(), names.end(), folder) != names.end();
  };
  for (string fn : {"list_build_props",
                    "delete_folders",
                    "force_delete_folders",
                    "debloat_folders",
                    "force_debloat_folders"}) {
    vector<string> items;
    if (!NikList(data, fn, &items))
      return false;
    if (items.empty())
      continue;
    if (fn == "list_build_props") {
      for (const auto& property : items)
        if (!NikProperty(module, property))
          return false;
    } else if (fn == "force_delete_folders") {
      // These are names the installer did not find. Never search for or
      // remove them on the new slot, even if it now has a matching app.
      if (module == "GmsCore") {
        if (items != names)
          return false;
        *check_legacy = true;
      } else {
        for (const auto& folder : items) {
          if (known(folder))
            continue;
          if (!Component(folder))
            return false;
          if (module == "DevicePersonalizationServices" &&
              folder.rfind("DevicePersonalizationPrebuilt", 0) == 0)
            continue;
          if (module == "PrivateComputeServices" &&
              folder.rfind("DeviceIntelligenceNetworkPrebuilt", 0) == 0)
            continue;
          return false;
        }
      }
    } else if (fn == "delete_folders") {
      // Setup, backup and GMS components are never displaced.
      if (module == "GmsCore" ||
          string(kNikModules.at(module).priority) == "07")
        return false;
      for (const auto& item : items) {
        auto path = Split(item, '/');
        string part = "system";
        if (path.size() == 3 &&
            (path[0] == "product" || path[0] == "system_ext" ||
             path[0] == "system")) {
          part = path[0];
          path.erase(path.begin());
        }
        if (path.size() != 2 || Ends(item, "/") ||
            (path[0] != "app" && path[0] != "priv-app") || !known(path[1]))
          return false;
        (*replacements)[part].insert(path[0] + "/" + path[1]);
      }
    } else
      return false;
  }
  return true;
}

bool ReadList(const string& data, vector<string>* entries) {
  bool version = false, list = false, inside = false, done = false;
  for (auto line : Split(data, '\n')) {
    if (Ends(line, "\r"))
      line.pop_back();
    if (inside) {
      if (line == "EOF") {
        inside = false;
        done = true;
      } else if (!line.empty()) {
        if (Ends(line, "|") && !Ends(line, "||"))
          line.pop_back();
        if (entries->size() >= kFileLimit || line.empty() ||
            line.front() == '/' || line.back() == '/' || line.size() > 1024)
          return false;
        entries->push_back(line);
      }
      continue;
    }
    line.erase(0, line.find_first_not_of(" \t"));
    if (line == "# ADDOND_VERSION=3" || line == "# ADDOND_VERSION=2")
      version = true;
    if (line == "list_files() {" || line == "list_files()" ||
        line == "list_files(){")
      list = true;
    if (line == "}")
      list = false;
    if (list && line.compare(0, 3, "cat") == 0) {
      line.erase(std::remove_if(line.begin(),
                                line.end(),
                                [](char c) { return c == ' ' || c == '\t'; }),
                 line.end());
      if (done || !(line == "cat<<EOF" || line == "cat<<'EOF'" ||
                    line == "cat<<\"EOF\""))
        return false;
      inside = true;
    }
  }
  return version && done && !inside && !entries->empty();
}

// MindTheGapps 17 arm64 20261127. Never accept arbitrary init rules,
// certificates or system APEXes from a script, even at these exact paths.
const map<string, string> kPinned = {
    {"product/etc/init/gapps.rc",
     "c39439ea6fe0b6971ca360f1e7c4412248959f39044075d9f14ad1ac20cbf62d"},
    {"product/etc/security/fsverity/gms_fsverity_cert.der",
     "1a78f5d70b87441c7d13384179e377f4f3105be25814eef05cd95d1b736775b9"},
    {"product/apex/com.google.android.gmssystem.prodvic.apex",
     "fd56d1e45eb46c9a56253129242231c0d47555e568870ae39c1317ca818efa4c"},
};

// NikGapps Core 17 arm64, 20261110 and 20261119. Restrict the extra
// certificate and native libraries to the reviewed GmsCore payload.
const map<string, string> kNikPinned = {
    {"product/etc/security/fsverity/play_store_fsi_cert.der",
     "37aabd485044e3af6d84755268faf8392e226ca0d188be6a80335525ce0ec6ff"},
    {"product/lib/libjni_latinimegoogle.so",
     "442a2a8bfcb25489564bc9433a916fa4dc0dba9000fe6f6f03f5939b985091e6"},
    {"product/lib64/libgdx.so",
     "dbb66c8d0e07cee88ebfe1974c40dfa35518159d94e7beeb4a72eb5bec0708d3"},
    {"product/lib64/libjni_latinimegoogle.so",
     "b1049983e6ac5cfc6d1c66e38959751044fad213dff0637a6cf1d2a2703e754f"},
};

bool Matches(const File& file,
             const string& expected,
             const Checkpoint& check) {
  std::unique_ptr<FILE, int (*)(FILE*)> f(fopen(file.source.c_str(), "re"),
                                          fclose);
  if (!f)
    return false;
  SHA256_CTX context;
  SHA256_Init(&context);
  vector<char> bytes(128 * 1024);
  size_t count;
  while ((count = fread(bytes.data(), 1, bytes.size(), f.get()))) {
    if (!check())
      return false;
    SHA256_Update(&context, bytes.data(), count);
  }
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256_Final(digest, &context);
  string hex;
  for (unsigned char b : digest) {
    hex += "0123456789abcdef"[b >> 4];
    hex += "0123456789abcdef"[b & 15];
  }
  return !ferror(f.get()) && hex == expected;
}

bool Allowed(const string& path) {
  auto p = Split(path, '/');
  if (!std::all_of(p.begin(), p.end(), Component) || p.size() < 2)
    return false;
  if (p[0] == "app" || p[0] == "priv-app") {
    return (p.size() == 3 && Ends(path, ".apk")) ||
           (p.size() == 5 && p[2] == "lib" && Ends(path, ".so"));
  }
  if (p[0] == "etc")
    return p.size() == 3 && Ends(path, ".xml") &&
           (p[1] == "permissions" || p[1] == "default-permissions" ||
            p[1] == "sysconfig");
  return (p[0] == "overlay" && p.size() == 2 && Ends(path, ".apk")) ||
         path == "framework/com.google.android.maps.jar" ||
         path == "framework/com.google.android.dialer.support.jar" ||
         path == "lib64/libjni_latinimegoogle.so";
}

bool Metadata(const string& path,
              bool directory,
              File* file,
              [[maybe_unused]] bool nik_parent = false) {
  struct stat st{};
  if (lstat(path.c_str(), &st) ||
      !(directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)) ||
      st.st_size < 0)
    return false;
  file->source = path;
  file->size = directory ? 0 : st.st_size;
#ifdef __ANDROID__
  struct statvfs mount{};
  // NikGapps creates parent directories as system:system, mode 0755.
  // Files and the addon.d directory must still be owned by root.
  bool system_dir = directory && nik_parent && st.st_uid == AID_SYSTEM &&
                    st.st_gid == AID_SYSTEM && (st.st_mode & 07777) == 0755;
  if ((st.st_uid != 0 && !system_dir) || (st.st_mode & 0022) ||
      statvfs(path.c_str(), &mount) || !(mount.f_flag & ST_RDONLY))
    return false;
  char label[256]{};
  ssize_t n = lgetxattr(path.c_str(), "security.selinux", label, sizeof(label));
  if (n <= 0 || n >= static_cast<ssize_t>(sizeof(label)))
    return false;
  file->label = label;
  return file->label == "u:object_r:system_file:s0" ||
         file->label == "u:object_r:product_file:s0" ||
         file->label == "u:object_r:system_ext_file:s0";
#else
  file->label = "u:object_r:system_file:s0";
  return true;
#endif
}

using Inventory = map<string, map<string, File>>;

bool Collect(const string& root,
             const string& expected,
             Inventory* inventory,
             bool* check_legacy,
             Replacements* replacements,
             const Checkpoint& check) {
  string folder = root + "/system/addon.d";
  File dir;
  if (!Metadata(folder, true, &dir))
    return false;
  auto close_dir = [](DIR* d) { closedir(d); };
  std::unique_ptr<DIR, decltype(close_dir)> files(opendir(folder.c_str()),
                                                  close_dir);
  if (!files)
    return false;
  std::set<string> apks, modules;
  uint64_t size = 0;
  size_t count = 0;
  for (;;) {
    if (!check())
      return false;
    errno = 0;
    auto* entry = readdir(files.get());
    if (!entry) {
      if (errno)
        return false;
      break;
    }
    string name = entry->d_name;
    if (!Ends(name, ".sh"))
      continue;
    File script;
    if (!Component(name) || ++count > kFileLimit ||
        !Metadata(folder + "/" + name, false, &script) || !script.size ||
        script.size > kListLimit)
      return false;
    std::string data(script.size, '\0');
    FILE* input = fopen(script.source.c_str(), "re");
    if (!input)
      return false;
    bool ok = fread(data.data(), 1, data.size(), input) == data.size();
    fclose(input);
    vector<string> entries;
    const string module = NikModuleName(name);
    if ((!module.empty() && !modules.insert(module).second) || !ok ||
        !KnownScript(name, data, module, check_legacy, replacements) ||
        !ReadList(data, &entries))
      return false;
    (*inventory)["system"]["addon.d/" + name] = script;
    bool any = false;
    bool has_record = false, has_app = false, has_archive = false;
    for (string path : entries) {
      if (!check())
        return false;
      string part = "system";
      auto slash = path.find('/');
      if (slash == string::npos || ++count > kFileLimit)
        return false;
      auto prefix = path.substr(0, slash);
      if (prefix == "product" || prefix == "system_ext" || prefix == "system") {
        part = prefix;
        path.erase(0, slash + 1);
      }
      auto pin = kPinned.find(part + "/" + path);
      auto nik = kNikPinned.find(part + "/" + path);
      bool keyboard =
          module == "GBoard" && (path == "lib/libjni_latinimegoogle.so" ||
                                 path == "lib64/libjni_latinimegoogle.so");
      bool nik_pin =
          (module == "GmsCore" || keyboard) && nik != kNikPinned.end();
      bool sketch = module == "MarkupGoogle" &&
                    path == "lib/arm64/libsketchology_native.so";
      if (!module.empty() &&
          (path.rfind("app/", 0) == 0 || path.rfind("priv-app/", 0) == 0) &&
          Ends(path, ".apk")) {
        if (path == kNikModules.at(module).apk && !has_app)
          has_app = true;
        else if (name.compare(0, 3, "10-"))
          return false;
      }
      bool resource = NikResource(module, part, path);
      if (resource && Ends(path, ".apk.gz"))
        has_archive = true;
      bool record = !module.empty() && part == "system" &&
                    path == "etc/permissions/" + module + ".prop";
      if (record)
        has_record = true;
      if (module == "GBoard" && keyboard && !nik_pin)
        return false;
      if (!resource && !sketch && pin == kPinned.end() && !nik_pin && !record &&
          !Allowed(path))
        return false;
      const string base = root + "/" + part;
      const string src = base + "/" + path;
      struct stat st{};
      if (lstat(src.c_str(), &st)) {
        if (errno == ENOENT && name == "70-fakegapps.sh" &&
            pin == kPinned.end())
          continue;  // Optional components of the installer.
        return false;
      }
      char resolved[PATH_MAX];
      File file;
      if (!realpath(src.c_str(), resolved) || src != resolved ||
          !Metadata(src, false, &file) || file.size == 0 ||
          file.size > kSizeLimit - size)
        return false;
      if ((pin != kPinned.end() && !Matches(file, pin->second, check)) ||
          (nik_pin && !Matches(file, nik->second, check)) ||
          (sketch && !Matches(file,
                              "116fe4498078d2e099197f82631baedb60436ef72aea2156"
                              "26cb52e7bd9181dd",
                              check)) ||
          (record && file.size > kListLimit))
        return false;
      file.nik_module = !module.empty();
      // Both installers include a gesture-typing library also shipped by
      // the ROM. Preserve the verified target's copy on each update.
      file.keep_rom_file =
          (module == "DevicePersonalizationServices" && resource) ||
          (part == "product" &&
           ((module == "GmsCore" &&
             path == "etc/sysconfig/contextual_search.xml") ||
            ((name == "30-gapps.sh" || nik_pin) &&
             path == "lib64/libjni_latinimegoogle.so")));
      size += file.size;
      (*inventory)[part][path] = file;
      any = true;
      if (Ends(path, ".apk") || Ends(path, ".apex"))
        apks.emplace("/" + part + "/" + path);
    }
    if (!any)
      return false;
    if (!module.empty() && name.compare(0, 3, "10-") &&
        (!has_record || !has_app))
      return false;
    if ((module == "GoogleChrome" || module == "WebViewGoogle" ||
         module == "TrichromeLibrary") &&
        !has_archive)
      return false;
  }
  if ((modules.count("SetupWizard") && modules.count("SetupWizardPixel")) ||
      (modules.count("GoogleRestore") && modules.count("GoogleRestorePixel")) ||
      (modules.count("WebViewGoogle") && !modules.count("TrichromeLibrary")) ||
      (modules.count("GoogleChrome") && !modules.count("TrichromeLibrary")))
    return false;
  for (const auto& [part, dirs] : *replacements) {
    auto& files = (*inventory)[part];
    for (const auto& dir : dirs) {
      auto first = files.lower_bound(dir + "/");
      if (first != files.end() && first->first.rfind(dir + "/", 0) == 0)
        return false;
    }
  }
  if (apks.count("/product/apex/com.google.android.gmssystem.prodvic.apex") &&
      (!inventory->at("product").count("etc/init/gapps.rc") ||
       !inventory->at("product").count(
           "etc/security/fsverity/gms_fsverity_cert.der")))
    return false;
  if (expected.empty() || expected.size() > 4096 || expected.back() == ',')
    return false;
  for (const auto& apk : Split(expected, ',')) {
    if (!apks.count(apk))
      return false;
  }
  return !apks.empty();
}

bool SetLabel(ext2_filsys fs, ext2_ino_t ino, const string& label) {
  struct ext2_xattr_handle* attrs = nullptr;
  if (ext2fs_xattrs_open(fs, ino, &attrs))
    return false;
  bool ok = !ext2fs_xattrs_read(attrs) &&
            !ext2fs_xattr_set(
                attrs, "security.selinux", label.c_str(), label.size() + 1) &&
            !ext2fs_xattrs_write(attrs);
  return !ext2fs_xattrs_close(&attrs) && ok;
}

bool Copy(ext2_filsys fs,
          ext2_ino_t parent,
          const string& name,
          const File& file,
          bool script,
          const Checkpoint& check) {
  ext2_ino_t ino;
  struct ext2_inode inode{};
  inode.i_mode = LINUX_S_IFREG | (script ? 0755 : 0644);
  inode.i_links_count = 1;
  if (ext2fs_new_inode(fs, parent, inode.i_mode, nullptr, &ino))
    return false;
  ext2_extent_handle_t handle;
  if (ext2fs_extent_open2(fs, ino, &inode, &handle))
    return false;
  ext2fs_extent_free(handle);
  if (ext2fs_write_new_inode(fs, ino, &inode))
    return false;
  ext2fs_inode_alloc_stats2(fs, ino, 1, 0);
  auto err = ext2fs_link(fs, parent, name.c_str(), ino, EXT2_FT_REG_FILE);
  if (err == EXT2_ET_DIR_NO_SPACE && !ext2fs_expand_dir(fs, parent))
    err = ext2fs_link(fs, parent, name.c_str(), ino, EXT2_FT_REG_FILE);
  if (err)
    return false;
  std::unique_ptr<FILE, int (*)(FILE*)> src(fopen(file.source.c_str(), "re"),
                                            fclose);
  ext2_file_t out;
  if (!src || ext2fs_file_open(fs, ino, EXT2_FILE_WRITE, &out))
    return false;
  vector<char> buf(128 * 1024);
  uint64_t left = file.size;
  while (left) {
    if (!check())
      break;
    unsigned n = std::min<uint64_t>(left, buf.size()), written = 0;
    if (fread(buf.data(), 1, n, src.get()) != n ||
        ext2fs_file_write(out, buf.data(), n, &written) || written != n)
      break;
    left -= n;
  }
  if (ext2fs_file_close(out) || left || !SetLabel(fs, ino, file.label))
    return false;
  // Check the newly allocated extents before allowing slot activation.
  ext2_file_t verify;
  if (fseek(src.get(), 0, SEEK_SET) || ext2fs_file_open(fs, ino, 0, &verify))
    return false;
  vector<char> actual(buf.size());
  left = file.size;
  while (left) {
    if (!check())
      break;
    unsigned n = std::min<uint64_t>(left, buf.size()), got = 0;
    if (fread(buf.data(), 1, n, src.get()) != n ||
        ext2fs_file_read(verify, actual.data(), n, &got) || got != n ||
        memcmp(buf.data(), actual.data(), n))
      break;
    left -= n;
  }
  return !ext2fs_file_close(verify) && !left;
}

bool IsDir(ext2_filsys fs, ext2_ino_t ino) {
  struct ext2_inode node{};
  return !ext2fs_read_inode(fs, ino, &node) && LINUX_S_ISDIR(node.i_mode);
}

bool CheckProduct(ext2_filsys fs,
                  ext2_ino_t* root,
                  const string& device,
                  const string& sdk) {
  ext2_ino_t dir;
  auto e = ext2fs_lookup(fs, *root, "system", 6, nullptr, &dir);
  if (!e && IsDir(fs, dir))
    *root = dir;
  ext2_ino_t prop;
  struct ext2_inode node{};
  if (ext2fs_lookup(fs, *root, "build.prop", 10, nullptr, &prop) ||
      ext2fs_read_inode(fs, prop, &node) || !LINUX_S_ISREG(node.i_mode) ||
      !node.i_size || node.i_size > kListLimit)
    return false;
  ext2_file_t f;
  if (ext2fs_file_open(fs, prop, 0, &f))
    return false;
  string text(node.i_size, '\0');
  unsigned n = 0;
  auto rc = ext2fs_file_read(f, text.data(), node.i_size, &n);
  if (ext2fs_file_close(f) || rc || n != text.size())
    return false;
  auto lines = Split(text, '\n');
  auto has = [&](const string& key) {
    return std::find(lines.begin(), lines.end(), key) != lines.end();
  };
  return !device.empty() && !sdk.empty() && has("ro.aospa.device=" + device) &&
         has("ro.build.version.sdk=" + sdk) &&
         has("ro.aospa.build.flavor=vanilla") && has("ro.aospa.ota.addons=1") &&
         (has("ro.aospa.build.variant=official") ||
          has("ro.aospa.build.variant=stable"));
}

bool NoLegacyGms(ext2_filsys fs, ext2_ino_t root) {
  for (string folder : {"app", "priv-app"}) {
    ext2_ino_t dir;
    auto err =
        ext2fs_lookup(fs, root, folder.c_str(), folder.size(), nullptr, &dir);
    if (err == EXT2_ET_FILE_NOT_FOUND)
      continue;
    if (err || !IsDir(fs, dir))
      return false;
    for (const auto* name : kLegacyGms) {
      ext2_ino_t ino;
      if (ext2fs_lookup(fs, dir, name, strlen(name), nullptr, &ino) !=
          EXT2_ET_FILE_NOT_FOUND)
        return false;
    }
  }
  return true;
}

// Keep replaced stock apps outside the two package scan directories. Never
// delete an APK or use a path from a script as an arbitrary filesystem path.
int UpdateParent(ext2_ino_t,
                 int entry,
                 struct ext2_dir_entry* item,
                 int,
                 int,
                 char*,
                 void* opaque) {
  if (entry != DIRENT_DOT_DOT_FILE)
    return 0;
  item->inode = *static_cast<ext2_ino_t*>(opaque);
  return DIRENT_CHANGED | DIRENT_ABORT;
}

bool PreserveOriginals(ext2_filsys fs,
                       ext2_ino_t root,
                       const string& src,
                       const std::set<string>& paths,
                       bool write,
                       const Checkpoint& check) {
  ext2_ino_t archive = 0;
  const char* folder = "ota-originals";
  for (const auto& path : paths) {
    if (!check())
      return false;
    struct stat st{};
    if (!lstat((src + "/" + path).c_str(), &st) || errno != ENOENT)
      return false;
    auto parts = Split(path, '/');
    ext2_ino_t parent, app;
    auto lookup = [&](ext2_ino_t dir, const string& name, ext2_ino_t* child) {
      return ext2fs_lookup(fs, dir, name.c_str(), name.size(), nullptr, child);
    };
    auto rc = lookup(root, parts[0], &parent);
    if (rc == EXT2_ET_FILE_NOT_FOUND)
      continue;
    if (rc || !IsDir(fs, parent))
      return false;
    rc = lookup(parent, parts[1], &app);
    if (rc == EXT2_ET_FILE_NOT_FOUND)
      continue;
    ext2_ino_t old_parent;
    if (rc || !IsDir(fs, app) || lookup(app, "..", &old_parent) ||
        old_parent != parent)
      return false;
    if (!archive) {
      ext2_ino_t existing;
      if (lookup(root, folder, &existing) != EXT2_ET_FILE_NOT_FOUND)
        return false;
      if (!write)
        continue;
      File metadata;
      if (!Metadata(src, true, &metadata) ||
          ext2fs_mkdir(fs, root, 0, folder) || lookup(root, folder, &archive) ||
          !SetLabel(fs, archive, metadata.label))
        return false;
    }
    string dest = parts[0] + "-" + parts[1];
    struct ext2_inode before{}, after{};
    if (ext2fs_link(fs, archive, dest.c_str(), app, EXT2_FT_DIR) ||
        ext2fs_unlink(fs, parent, parts[1].c_str(), app, 0) ||
        ext2fs_dir_iterate2(fs, app, 0, nullptr, UpdateParent, &archive) ||
        lookup(app, "..", &old_parent) || old_parent != archive ||
        ext2fs_read_inode(fs, parent, &before) || before.i_links_count < 3 ||
        ext2fs_read_inode(fs, archive, &after) ||
        after.i_links_count >= EXT2_LINK_MAX)
      return false;
    --before.i_links_count;
    ++after.i_links_count;
    if (ext2fs_write_inode(fs, parent, &before) ||
        ext2fs_write_inode(fs, archive, &after))
      return false;
  }
  return true;
}

// Inspect every destination before allocating the first inode. Never replace
// a ROM file, add a split to a ROM package or follow a destination symlink.
bool Apply(ext2_filsys fs,
           const string& src,
           const map<string, File>& files,
           ext2_ino_t root,
           bool write,
           const Checkpoint& check) {
  uint64_t blocks = 0;
  for (const auto& [path, file] : files) {
    if (!check())
      return false;
    blocks += (file.size + fs->blocksize - 1) / fs->blocksize + 1;
    auto parts = Split(path, '/');
    ext2_ino_t dir = root;
    string from = src;
    for (size_t i = 0; i < parts.size(); ++i) {
      const auto& name = parts[i];
      from += "/" + name;
      ext2_ino_t ino;
      auto err =
          ext2fs_lookup(fs, dir, name.c_str(), name.size(), nullptr, &ino);
      if (!err) {
        // Only keep known ROM files. Never follow a link or accept an
        // empty placeholder instead of the expected file.
        if (i + 1 == parts.size() && file.keep_rom_file) {
          struct ext2_inode node{};
          if (ext2fs_read_inode(fs, ino, &node) ||
              !LINUX_S_ISREG(node.i_mode) || !node.i_size)
            return false;
          break;
        }
        if (i + 1 == parts.size() || !IsDir(fs, ino) ||
            (!write && i == 1 && (parts[0] == "app" || parts[0] == "priv-app")))
          return false;
      } else {
        if (err != EXT2_ET_FILE_NOT_FOUND)
          return false;
        if (!write)
          break;
        if (i + 1 == parts.size()) {
          if (!Copy(fs, dir, name, file, parts[0] == "addon.d", check))
            return false;
          break;
        }
        File metadata;
        if (!Metadata(from, true, &metadata, file.nik_module))
          return false;
        err = ext2fs_mkdir(fs, dir, 0, name.c_str());
        if (err == EXT2_ET_DIR_NO_SPACE && !ext2fs_expand_dir(fs, dir))
          err = ext2fs_mkdir(fs, dir, 0, name.c_str());
        if (err ||
            ext2fs_lookup(fs, dir, name.c_str(), name.size(), nullptr, &ino) ||
            !SetLabel(fs, ino, metadata.label))
          return false;
      }
      dir = ino;
    }
  }
  return write || (blocks < ext2fs_free_blocks_count(fs->super) &&
                   files.size() < fs->super->s_free_inodes_count);
}
}  // namespace

map<string, uint64_t> EstimateCowGrowth(const string& root,
                                        const string& required) {
  Inventory inventory;
  Replacements replacements;
  bool legacy = false;
  if (!Collect(root, required, &inventory, &legacy, &replacements, [] {
        return true;
      }))
    return {};

  // Full v2 payloads already budget for the original compressed blocks.
  // Allow uncompressible file data, COW headers and ext4 directory, inode
  // and bitmap updates. Only partitions in the inventory need extra space.
  map<string, uint64_t> growth;
  for (const auto& [name, files] : inventory) {
    uint64_t blocks = 0;
    for (const auto& entry : files)
      blocks += (entry.second.size + 4095) / 4096;
    growth[name] = blocks * (4096 + 64) + files.size() * 65536 + (8 << 20);
  }
  return growth;
}

bool Restore(const string& root,
             const map<string, string>& targets,
             const string& required_apks,
             const string& device,
             const string& sdk,
             const StageImage& stage,
             const Checkpoint& check) {
  Inventory inventory;
  Replacements replacements;
  bool check_legacy = false;
  if (!Collect(root,
               required_apks,
               &inventory,
               &check_legacy,
               &replacements,
               check)) {
    ADDON_ERROR("incomplete or unsupported addon.d list");
    return false;
  }
  if (check_legacy) {
    for (const auto* part : {"system", "system_ext", "product"})
      inventory.try_emplace(part);
  }
  for (bool write : {false, true}) {
    for (const auto& [part, files] : inventory) {
      if (!check())
        return false;
      if (write && files.empty() && !replacements.count(part))
        continue;
      auto it = targets.find(part);
      if (it == targets.end())
        return false;
      auto edit = [&](const string& path) {
        ext2_filsys fs = nullptr;
        if (ext2fs_open(path.c_str(),
                        EXT2_FLAG_64BITS |
                            (write ? EXT2_FLAG_RW | EXT2_FLAG_EXCLUSIVE : 0),
                        0,
                        0,
                        unix_io_manager,
                        &fs)) {
          ADDON_ERROR("cannot open inactive " << part);
          return false;
        }
        fs->umask = 0022;
        ext2_ino_t start = EXT2_ROOT_INO;
        bool ok = fs->super->s_state == EXT2_VALID_FS &&
                  ext2fs_has_feature_extents(fs->super) &&
                  !ext2fs_has_feature_journal_needs_recovery(fs->super) &&
                  (part != "system" || CheckProduct(fs, &start, device, sdk)) &&
                  (write || !check_legacy || NoLegacyGms(fs, start)) &&
                  (!write || !ext2fs_read_bitmaps(fs)) &&
                  Apply(fs, root + "/" + part, files, start, write, check) &&
                  (!replacements.count(part) ||
                   PreserveOriginals(fs,
                                     start,
                                     root + "/" + part,
                                     replacements.at(part),
                                     write,
                                     check));
        if (ext2fs_close_free(&fs) || !ok) {
          ADDON_ERROR((write ? "copy failed on " : "incompatible destination ")
                      << part);
          return false;
        }
        return true;
      };
      // Preflight all original targets first, even when only one changes.
      if (!(write && stage ? stage(part, edit) : edit(it->second)))
        return false;
    }
  }
  return true;
}
}  // namespace chromeos_update_engine::addons
