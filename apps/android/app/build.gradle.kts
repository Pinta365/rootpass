plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "guru.k56.rootpass"
    compileSdk = 37
    compileSdkMinor = 2

    defaultConfig {
        applicationId = "guru.k56.rootpass"
        // API 30: BiometricPrompt with BIOMETRIC_STRONG | DEVICE_CREDENTIAL and a CryptoObject ([DEV-4]).
        minSdk = 30
        targetSdk = 37
        // Play needs a higher versionCode for every upload: CI passes its run number ([docs/ANDROID.md]).
        versionCode = System.getenv("ROOTPASS_VERSION_CODE")?.toIntOrNull() ?: 1
        versionName = "0.7.0-rc.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "E2E", "false")
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    // One signing key for every build when ROOTPASS_KEYSTORE is set (CI decodes it from a secret, docs/ANDROID.md), so
    // that a newer APK installs over an older one. Without it, debug builds use the machine's own debug key and
    // release builds are unsigned.
    val keystore = System.getenv("ROOTPASS_KEYSTORE")?.takeIf { it.isNotEmpty() }?.let(::file)
    val signing = keystore?.takeIf { it.exists() }?.let { ks ->
        signingConfigs.create("rootpass") {
            storeFile = ks
            storePassword = System.getenv("ROOTPASS_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("ROOTPASS_KEY_ALIAS")
            keyPassword = System.getenv("ROOTPASS_KEY_PASSWORD") ?: System.getenv("ROOTPASS_KEYSTORE_PASSWORD")
        }
    }

    // Instrumented tests run on the e2e build type with -Pe2e (CI job android-device); unit tests stay on debug.
    testBuildType = if (project.hasProperty("e2e")) "e2e" else "debug"
    // The invented items of the store screenshots (StoreScreenshotsTest), in the test APK only.
    sourceSets.getByName("androidTest").assets.srcDir(rootProject.file("../../docs/store/demo"))
    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            if (signing != null) signingConfig = signing
        }
        // Minified (review A9): R8 drops unused library code; names stay readable (app/proguard-rules.pro).
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (signing != null) signingConfig = signing
        }
        // Instrumented end-to-end tests only (CI job android-device): http to dev hosts on 127.0.0.1 through adb
        // reverse. Never uploaded or shipped; its own package, so it never touches a real install.
        // Minified like the release build, so that the emulator tests also check the R8 rules.
        create("e2e") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".e2e"
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro", "proguard-e2e.pro")
            buildConfigField("boolean", "E2E", "true")
            matchingFallbacks += listOf("debug")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs.useLegacyPackaging = false
    }
}

// The Rust core and its Kotlin binding are built by scripts/build-rust.sh into app/generated, not checked in.
androidComponents {
    onVariants { variant ->
        variant.sources.kotlin?.addStaticSourceDirectory("generated/uniffi")
        variant.sources.jniLibs?.addStaticSourceDirectory("generated/jniLibs")
    }
}

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.activity.compose)
    implementation(libs.coroutines.android)
    implementation(libs.camera.camera2)
    implementation(libs.camera.lifecycle)
    implementation(libs.camera.view)
    constraints {
        implementation(libs.fragment) { because("camera-view brings an outdated one through appcompat") }
    }
    implementation(libs.zxing.core)
    // UniFFI's Kotlin binding calls the Rust library through JNA.
    implementation("${libs.jna.get()}@aar")

    testImplementation(libs.junit)
    testImplementation(libs.json)
    testImplementation(libs.jna)
    androidTestImplementation(libs.test.runner)
    androidTestImplementation(libs.test.ext.junit)
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.compose.ui.test)
    androidTestImplementation(libs.uiautomator)
}

// JVM tests load the core built for the host (`cargo build -p rootpass-ffi --release`) when it exists.
tasks.withType<Test>().configureEach {
    systemProperty("jna.library.path", rootProject.file("../../target/release").absolutePath)
}
