# Native Android integration — KitHunter (Capacitor 9)

The web app uses the native bridge only when running on Android. It retains its browser share/download path otherwise.

Requirements confirmed on the owner's device: @capacitor/core, @capacitor/android and @capacitor/cli 9.2.1; installation of @capacitor/share 9.0.3 and @capacitor/filesystem 9.0.0 succeeded. Verify installed versions with npm ls.

The app's `capacitor.config.json` uses `webDir: "www"`. Back up the existing project. Merge the contents of this handoff's `www` into the existing `KitHunter/www`, replacing index.html and adding assets/ocean-atlas. Do not delete the existing www folder or unrelated assets.

For native Save Image:
- Copy KitHunterImageSaverPlugin.java into android/app/src/main/java/com/playkithunter/app/ (same package as MainActivity.java).
- Inspect MainActivity.java first and preserve any existing overrides or plugin registrations. Register KitHunterImageSaverPlugin.class in MainActivity's onCreate before calling super.onCreate(savedInstanceState). If MainActivity does not have an onCreate, add one with import android.os.Bundle. Do not overwrite existing project-specific logic.
- The optional native Save Image plugin invokes Android's user-controlled ACTION_CREATE_DOCUMENT picker, writes the generated PNG to the selected destination, and requests no broad storage permissions.

The regular native Share button uses Filesystem CACHE to create the PNG and the Share plugin to open the system share picker; no external image upload. The generated web source has an explicit head tag necessary for Capacitor's bridge. If a plugin is missing it displays a clear message. Files are shared from kithunter-postcards within the app cache. Old postcard cache files are pruned after 24 hours on subsequent exports.

From the project root after updating web and native source, run npx cap sync android. Preserve app ID, existing GPS permissions, signing keys and configuration. Do not run npm audit fix --force automatically. Inspect npm audit results before release. Check that the Android FileProvider allows app cache sharing; do not widen file access if not necessary. Build and test in Android Studio before creating any signed AAB. Test sharing to WhatsApp and receiving-app support for Instagram Stories/Facebook, native Save Image, cancel/retry, existing GPS and account flows on real devices.

Local QA: JavaScript syntax, browser smoke test and simulated native bridge calls passed (PNG base64, CACHE/file URI, share invocation, Save Image callback/cancel). Native Java has not been compiled against the owner's actual Android project and real-device tests remain pending. No live website or Play release changes.
