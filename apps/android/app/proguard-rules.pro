# R8 rules for the minified builds (release and e2e; review A9).
#
# Names stay readable: no obfuscation, so crash reports and the instrumented tests (which run against the e2e build)
# see the same classes as the source. R8 still removes unused library code and optimises.
-dontobfuscate

# The app's own code: entry points are named in the manifest, Compose and the tests call into it. Kept whole.
-keep class guru.k56.rootpass.** { *; }

# UniFFI's Kotlin binding calls the Rust library through JNA, which finds Java methods, fields and structures by
# reflection and from native code.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { *; }
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
