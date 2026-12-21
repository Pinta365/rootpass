# Extra R8 rules for the e2e build only. The instrumented tests run in the app's process and call the libraries the
# app ships (Compose, AndroidX, Kotlin) from the test APK, which R8 cannot see; keep those whole there. The release
# build does not use this file, so the tests still check the app's own rules (proguard-rules.pro) and JNA.
-keep class androidx.** { *; }
-keep class kotlin.** { *; }
-keep class kotlinx.** { *; }
-keep class org.json.** { *; }
-dontwarn org.junit.**
