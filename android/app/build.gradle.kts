plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

// Release signing (T-PUB-09, PUB-05): fail closed. The release keystore never
// lives in this repository; signingConfigs.release is configured only when all
// four environment variables are present, and the release packaging tasks
// below refuse with this list when any is missing — a release build can never
// silently fall back to the debug key or produce an unsigned artifact.
// Reading them through providers keeps the reads configuration-cache safe.
val releaseSigningEnvVars = listOf(
    "ZERO_ANDROID_KEYSTORE",
    "ZERO_ANDROID_KEYSTORE_PASSWORD",
    "ZERO_ANDROID_KEY_ALIAS",
    "ZERO_ANDROID_KEY_PASSWORD",
)
val releaseSigningEnv = releaseSigningEnvVars.associateWith { variable ->
    providers.environmentVariable(variable).orNull?.takeIf { it.isNotBlank() }
}
val releaseSigningConfigured =
    releaseSigningEnvVars.all { variable -> releaseSigningEnv[variable] != null }

// Validates a release version name the same way the CLI release manifest
// validates its version (docs/packaging.md), so CI cannot inject a path or
// junk through ZERO_VERSION_NAME.
fun releaseVersionName(value: String): String {
    val valid =
        value.length in 1..32 &&
            value.first().isLetterOrDigit() &&
            !value.contains("..") &&
            value.all { it.isLetterOrDigit() || it == '.' || it == '+' || it == '-' }
    if (!valid) {
        throw GradleException(
            "ZERO_VERSION_NAME must start with a letter or digit and contain only letters, " +
                "digits, '.', '+', '-'; got '$value'",
        )
    }
    return value
}

android {
    namespace = "ai.zero.app"
    compileSdk = libs.versions.compileSdk.get().toInt()

    defaultConfig {
        applicationId = "ai.zero.app"
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        // Overridable per release build (store/release-checklist.md Section 1):
        // CI sets ZERO_VERSION_CODE / ZERO_VERSION_NAME from the tag and the
        // Play version code; a local build keeps the checked-in defaults.
        val versionCodeEnv = providers.environmentVariable("ZERO_VERSION_CODE").orNull
        versionCode =
            when (versionCodeEnv) {
                null -> 1
                else ->
                    versionCodeEnv.toIntOrNull()?.takeIf { it > 0 }
                        ?: throw GradleException(
                            "ZERO_VERSION_CODE must be a positive integer, got '$versionCodeEnv'",
                        )
            }
        versionName =
            releaseVersionName(
                providers.environmentVariable("ZERO_VERSION_NAME").orNull ?: "0.1.0",
            )
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }

    signingConfigs {
        if (releaseSigningConfigured) {
            create("release") {
                storeFile = File(releaseSigningEnv["ZERO_ANDROID_KEYSTORE"]!!)
                storePassword = releaseSigningEnv["ZERO_ANDROID_KEYSTORE_PASSWORD"]
                keyAlias = releaseSigningEnv["ZERO_ANDROID_KEY_ALIAS"]
                keyPassword = releaseSigningEnv["ZERO_ANDROID_KEY_PASSWORD"]
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            // R8 runs for every release build; the mapping file lands in
            // app/build/outputs/mapping/release/mapping.txt and is uploaded
            // with the release (store/release-checklist.md Section 3).
            isMinifyEnabled = true
            isDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}

dependencies {
    implementation(project(":core"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.service)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.fragment.ktx)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.work.runtime.ktx)

    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.material.icons.extended)

    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.zxing.core)
    implementation(libs.unifiedpush.connector)

    testImplementation(libs.junit4)
    testImplementation(libs.kotlinx.coroutines.test)
}

// Fail closed (T-PUB-09): the release packaging tasks stop before producing
// an artifact when the signing environment is incomplete, and they check the
// keystore path early so a bad path is a clear error instead of an AGP
// internals failure. lintRelease and the tests are deliberately not gated:
// they do not produce a signed artifact.
//
// The doFirst actions below only capture local plain-data copies (the
// configuration cache cannot serialize script-object references), and the
// decision itself comes from the configuration-time provider reads above,
// which invalidate the configuration cache when the variables change.
tasks.matching { it.name == "packageRelease" || it.name == "bundleRelease" }.configureEach {
    val configured = releaseSigningConfigured
    val env = releaseSigningEnv.toMap()
    val names = releaseSigningEnvVars.toList()
    doFirst {
        if (!configured) {
            val missing = names.filterNot { variable -> env[variable] != null }
            throw GradleException(
                "release signing is not configured; missing ${missing.joinToString(", ")}. " +
                    "Set ZERO_ANDROID_KEYSTORE, ZERO_ANDROID_KEYSTORE_PASSWORD, " +
                    "ZERO_ANDROID_KEY_ALIAS, and ZERO_ANDROID_KEY_PASSWORD to build a release " +
                    "artifact. The keystore and passwords live outside this repository " +
                    "(docs/packaging.md); a release build never falls back to the debug key.",
            )
        }
        val keystore = File(env["ZERO_ANDROID_KEYSTORE"]!!)
        if (!keystore.isFile) {
            throw GradleException(
                "ZERO_ANDROID_KEYSTORE points at '${keystore.absolutePath}', which is not " +
                    "a readable keystore file.",
            )
        }
    }
}
