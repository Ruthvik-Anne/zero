# Zero release rules (T-PUB-09, PUB-05). This file runs together with
# proguard-android-optimize.txt for every release build. The R8 mapping is
# written to app/build/outputs/mapping/release/mapping.txt and uploaded with
# each release so stack traces can be deobfuscated
# (store/release-checklist.md Section 3).

# Readable, deobfuscatable stack traces.
-keepattributes SourceFile,LineNumberTable,Signature,InnerClasses,EnclosingMethod,*Annotation*

# The mesh wire layer (ai.zero.core.mesh): frame codec, UDP client, handshake,
# offline queue, and the Ed25519/BLAKE3 primitives. It is statically
# referenced, but it is kept whole and unrenamed so the protocol never depends
# on what R8 reachability can prove, and mesh stack traces stay readable
# against the golden vectors in docs/android.md.
-keep class ai.zero.core.mesh.** { *; }

# The JSON RPC models (ai.zero.core.model) and their generated
# kotlinx.serialization serializers are the wire schema. Kept whole for the
# same reason: a rename that survives reachability analysis is still a schema
# change if a reflective serializer lookup is ever added.
-keep class ai.zero.core.model.** { *; }

# kotlinx.serialization library surface: the companion serializer() lookup used
# by reified and reflective decoders. The generated serializers for our models
# are already covered by the keeps above.
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-dontnote kotlinx.serialization.**

# WorkManager instantiates ListenableWorker subclasses reflectively through
# its default factory; without the constructor QueueRetryWorker is stripped
# and queue retries silently stop.
-keep class * extends androidx.work.ListenableWorker { public <init>(...); }

# UnifiedPush resolves receiver actions by name at runtime; the manifest
# receiver itself is already kept by AGP manifest rules.
-dontwarn org.unifiedpush.android.**

# BouncyCastle (Ed25519 + BLAKE3 in :core) references optional Java classes
# that do not exist on Android; R8 must not turn those into build failures.
# The reachable crypto code is kept by normal reachability.
-dontwarn org.bouncycastle.**
