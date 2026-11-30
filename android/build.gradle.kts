// Root build file. AGP 9.2.1 is the newest AGP whose minimum Gradle version is
// the installed 9.4.1 (AGP 9.3+ requires Gradle 9.5.0). AGP 9 compiles Kotlin
// itself (built-in Kotlin), so no kotlin-android plugin is applied anywhere.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
