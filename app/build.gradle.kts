import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.variant.ResValue
import java.util.Properties
import org.gradle.api.provider.MapProperty

plugins {
    alias(libs.plugins.android.application)
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.gms.google-services")
    alias(libs.plugins.ksp)
}

// Display names and defaults come from the vendored ky-ui brand configs (brand/README.md):
// Krotri ships on Play, GitHub, and our own F-Droid repo; Ky ships only in the main F-Droid repo
// (owner decision, 2026-12-10). Identifiers never change.
@Suppress("UNCHECKED_CAST")
fun loadBrand(fileName: String): Map<String, Any> = groovy.json.JsonSlurper().parseText(
    providers.fileContents(rootProject.layout.projectDirectory.file("brand/$fileName")).asText.get(),
) as Map<String, Any>

@Suppress("UNCHECKED_CAST")
fun brandNative(brand: Map<String, Any>, product: String, key: String): String =
    ((brand["products"] as Map<String, Map<String, Map<String, String>>>)
        .getValue(product).getValue("native").getValue(key))

@Suppress("UNCHECKED_CAST")
fun brandString(brand: Map<String, Any>, key: String): String =
    (brand["strings"] as Map<String, String>).getValue(key)

fun brandDefaultThemePair(brand: Map<String, Any>, profile: String): String {
    val raw = brand["defaultTheme"] as? String ?: "system"
    return if (raw == "system") {
        if (profile == "krotri") "heather-pair" else "busnes-pair"
    } else {
        raw
    }
}

@Suppress("UNCHECKED_CAST")
fun brandTokensFor(brand: Map<String, Any>): Map<String, String> {
    val products = brand["products"] as Map<String, Map<String, Map<String, String>>>
    return products.keys.flatMap { id ->
        listOf(id to brandNative(brand, id, "name"), "$id.launcher" to brandNative(brand, id, "launcherLabel"))
    }.toMap() + ("operatorLine" to brandString(brand, "operatorLine"))
}

val kyBrand = loadBrand("brand-build.json")
val krotriBrand = loadBrand("brand-build-krotri.json")
val kyBrandTokens = brandTokensFor(kyBrand)
val krotriBrandTokens = brandTokensFor(krotriBrand)

fun javaString(value: String) = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

fun com.android.build.api.dsl.ApplicationProductFlavor.applyBrand(
    profile: String,
    brand: Map<String, Any>,
    altBrand: Map<String, Any>,
) {
    // For Kotlin text with no Context; resources use src/main/brand-strings.xml instead.
    buildConfigField("String", "BRAND_PROFILE", javaString(profile))
    buildConfigField("String", "BRAND_NAME", javaString(brandNative(brand, "kypost", "name")))
    buildConfigField("String", "BRAND_ACCOUNT_NAME", javaString(brandNative(brand, "kyidentity", "name")))
    buildConfigField("String", "BRAND_DRIVE_NAME", javaString(brandNative(brand, "kydrive", "name")))
    buildConfigField("String", "BRAND_CALENDAR_NAME", javaString(brandNative(brand, "kycalendar", "name")))
    buildConfigField("String", "OPERATOR_LINE", javaString(brandString(brand, "operatorLine")))
    buildConfigField("String", "DEFAULT_THEME_PAIR", javaString(brandDefaultThemePair(brand, profile)))
    // The outer Subject of new client-encrypted mail; both profile subjects are recognized on read.
    buildConfigField("String", "ENCRYPTED_MAIL_SUBJECT", javaString(brandString(brand, "encryptedMailSubject")))
    buildConfigField("String", "ALT_ENCRYPTED_MAIL_SUBJECT", javaString(brandString(altBrand, "encryptedMailSubject")))
    // Krotri builds have the hosted server built in and link its legal pages; Ky builds ask for a server.
    val krotri = profile == "krotri"
    buildConfigField("String", "HOSTED_SERVER", javaString(if (krotri) "https://mail.krotri.app" else ""))
    buildConfigField("String", "REVIEW_PAIR_URL", javaString(if (krotri) "https://id.demo.krotri.app/review/pair" else ""))
    buildConfigField("String", "REVIEW_APP_ORIGIN", javaString(if (krotri) "https://mail.demo.krotri.app" else ""))
    buildConfigField("String", "EULA_URL", javaString(if (krotri) "https://krotri.com/eula.html" else ""))
    buildConfigField("String", "PRIVACY_URL", javaString(if (krotri) "https://krotri.com/privacy.html" else "https://busnes.app/privacy.html"))
}

// Each channel's suffix on the app and launcher labels. Distinct, so side-by-side installs (and
// the kypost:// chooser, see PairingChooserIsLegibleTest) tell the channels apart.
val channelLabelSuffix = mapOf("play" to "", "github" to " (GitHub)", "fdroid" to " (F-Droid)")

/** Renders src/main/brand-strings.xml, replacing each `{token}` with its brand name. */
abstract class BrandStrings : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val template: RegularFileProperty

    @get:Input
    abstract val tokens: MapProperty<String, String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun render() {
        val tokens = tokens.get()
        val text = Regex("""\{([\w.-]+)\}""").replace(template.get().asFile.readText()) { token ->
            val value = tokens[token.groupValues[1]] ?: throw GradleException("brand-strings.xml: unknown token ${token.value}")
            // XML escapes, then Android's own escapes for a string resource.
            value.replace("&", "&amp;").replace("<", "&lt;")
                .replace("\\", "\\\\").replace("'", "\\'").replace("\"", "\\\"")
        }
        outputDir.file("values/brand_strings.xml").get().asFile.apply { parentFile.mkdirs() }.writeText(text)
    }
}

// Environment first, so keystore.properties can hold only a path and an alias.
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

// providers.environmentVariable, never System.getenv: the latter reads the daemon's stale env.
fun signingValue(env: String, property: String): String? =
    providers.environmentVariable(env).orNull
        ?: providers.gradleProperty(env).orNull
        ?: providers.gradleProperty(property).orNull
        ?: keystoreProperties[property] as String?

val SECRET_PROPERTY_KEYS = listOf("storePassword", "keyPassword")

val keystoreFileHoldsSecrets = SECRET_PROPERTY_KEYS.any {
    !(keystoreProperties[it] as String?).isNullOrBlank()
}

if (keystoreFileHoldsSecrets) {
    logger.warn(
        "\n" +
            "WARNING: keystore.properties holds a signing password in cleartext.\n" +
            "         Move it to KYPOST_STORE_PASSWORD / KYPOST_KEY_PASSWORD and blank the fields.\n" +
            "         Rotate first — anything that has read the working tree has read the password.\n" +
            "         See keystore.properties.example. CI fails on this; see .github/workflows/ci.yml.\n",
    )
}

// A task rather than a configuration-time failure, so a developer mid-migration can still build.
tasks.register("checkSigningSecretsAreNotInTheTree") {
    group = "verification"
    description = "Fails if keystore.properties holds a signing password."
    val holdsSecrets = keystoreFileHoldsSecrets
    val path = keystorePropertiesFile.path
    doLast {
        if (holdsSecrets) {
            throw GradleException(
                "$path holds a signing password in cleartext. Move it to KYPOST_STORE_PASSWORD / " +
                    "KYPOST_KEY_PASSWORD, blank the fields in the file, and rotate the keystore " +
                    "passwords — see keystore.properties.example.",
            )
        }
    }
}

val signingMaterial: Map<String, String>? = run {
    val store = signingValue("KYPOST_KEYSTORE", "storeFile")
    val storePassword = signingValue("KYPOST_STORE_PASSWORD", "storePassword")
    val alias = signingValue("KYPOST_KEY_ALIAS", "keyAlias")
    val keyPassword = signingValue("KYPOST_KEY_PASSWORD", "keyPassword")
    if (store != null && storePassword != null && alias != null && keyPassword != null) {
        mapOf("storeFile" to store, "storePassword" to storePassword, "keyAlias" to alias, "keyPassword" to keyPassword)
    } else {
        null
    }
}

android {
    namespace = "org.kysecurity.mail"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "org.kysecurity.mail"
        minSdk = 31
        targetSdk = 36
        versionCode = 36
        versionName = "0.6.1.2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Re-checks the keyguard before every test class; see androidTest KeyguardGuard.kt.
        testInstrumentationRunnerArguments["listener"] = "org.kysecurity.mail.KeyguardGuard"
        buildConfigField(
            "boolean",
            "ENABLE_REVIEW_PAIRING",
            (providers.gradleProperty("enableReviewPairing").orNull == "true").toString(),
        )

        // FLAG_SECURE is unconditional unless this is overridden, and only the debug type below
        // can override it. See security/SecureWindow.kt for why the escape hatch exists at all.
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
        buildConfigField("String", "DEBUG_KYAUTH_CERT", "\"\"")

        // res/xml cannot read ${applicationId} the way the manifest can, so the account type is
        // injected as a string resource instead. It MUST track applicationId: AccountManager keys
        // account types globally across the device and binds each to a signing key, so two flavors
        // claiming one type means only the first-installed one has a working authenticator.
        // DeviceContactAccount derives the same value from BuildConfig; DeviceContactAccountTest
        // and AccountTypeMatchesManifestTest pin the two halves together. Set per-variant from
        // applicationId below, not here — see the androidComponents.onVariants block.

        // The sideloaded APK carries arm only. x86/x86_64 are ~10 MB of libsqlcipher.so that
        // serve emulators and a handful of Chromebooks, not phones. Deliberately a flag rather
        // than an unconditional filter: bundleRelease must run WITHOUT it so the Play bundle
        // keeps every ABI and Chromebooks still get served. See .github/workflows/release.yml.
        if (providers.gradleProperty("kypostArmOnlyApk").isPresent) {
            ndk {
                abiFilters.clear()
                abiFilters += listOf("armeabi-v7a", "arm64-v8a")
            }
        }
    }

    // Android identifies an app by applicationId AND signature, and Play re-signs under Play App
    // Signing while GitHub, Krotri F-Droid, and main F-Droid carry distinct channels/repos.
    // Distinct ids let each install side by side without clobbering local data:
    //   krotriPlay   -> org.kysecurity.mail (published Play listing; never change)
    //   krotriGithub -> org.kysecurity.mail.github (GitHub releases, Google-free)
    //   krotriFdroid -> org.kysecurity.mail.krotri.fdroid (our own F-Droid repo, Google-free; set in onVariants)
    //   kyGithub     -> org.kysecurity.mail.ky.github (self-hosted GitHub APK)
    //   kyFdroid     -> org.kysecurity.mail.fdroid (main F-Droid repo, Google-free)
    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        // Declared first for readability, but declaration order is NOT what AGP uses to pick the
        // default variant — left to itself it picks alphabetically. `./gradlew lint` analyses only
        // the default variant, so isDefault pins it to krotriPlay.
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applyBrand("krotri", krotriBrand, kyBrand)
            manifestPlaceholders["kyBrand"] = "krotri"
        }
        create("ky") {
            dimension = "brand"
            applyBrand("ky", kyBrand, krotriBrand)
            manifestPlaceholders["kyBrand"] = "ky"
        }
        create("play") {
            dimension = "channel"
            isDefault = true
            // No suffix. This id is in the Play listing; changing it breaks every tester's update.
            manifestPlaceholders["kyChannel"] = "play"
        }
        create("github") {
            dimension = "channel"
            applicationIdSuffix = ".github"
            manifestPlaceholders["kyChannel"] = "github"
        }
        create("fdroid") {
            dimension = "channel"
            applicationIdSuffix = ".fdroid"
            manifestPlaceholders["kyChannel"] = "fdroid"
        }
    }

    // Only the Play channel includes Google Play Services / Firebase.
    // Every non-Play channel (krotriGithub, krotriFdroid, kyGithub, kyFdroid) is Google-free and uses
    // UnifiedPush from src/fdroid. All builds use ZXing from main.
    sourceSets {
        // Both `java` and `kotlin`: AGP's java.srcDir alone does not reach the Kotlin compiler for
        // a flavor source set, so the sources resolve for javac and are invisible to kotlinc —
        // which shows up as "Unresolved reference 'ChannelPush'" and nothing else.
        getByName("play").java.directories += "src/gms/java"
        getByName("play").kotlin.directories += "src/gms/java"
        getByName("play").manifest.srcFile("src/gms/AndroidManifest.xml")

        getByName("github").java.directories += "src/fdroid/java"
        getByName("github").kotlin.directories += "src/fdroid/java"
    }

    signingConfigs {
        signingMaterial?.let { material ->
            create("release") {
                storeFile = file(material.getValue("storeFile"))
                storePassword = material.getValue("storePassword")
                keyAlias = material.getValue("keyAlias")
                keyPassword = material.getValue("keyPassword")
            }
        }
    }

    // Explicit fatal list rather than warningsAsErrors, which would need a 383-entry baseline.
    lint {
        abortOnError = true
        // Every fatal check targets production code, manifests, and layouts; skipping test sources
        // avoids redundant lintAnalyze*Test tasks across variants in CI.
        ignoreTestSources = true
        fatal += listOf(
            // A fatal entry naming a check lint cannot resolve is a warning about itself, not a
            // gate. "ExportedActivity" sat in this list and was one; this is what would have said so.
            "UnknownIssueId",
            // Attack surface reachable by other apps on the device. Exported *activities* have no
            // lint check at all — see checkExportedComponents below, which gates them.
            "ExportedService",
            "ExportedReceiver",
            "ExportedContentProvider",
            "ExportedPreferenceActivity",
            "GrantAllUris",
            "UnsafeIntentLaunch",
            // The mail renderer's posture. See EmailDetailActivity's WebView settings.
            "SetJavaScriptEnabled",
            // Transport.
            "TrustAllX509TrustManager",
            "InsecureBaseConfiguration",
            "CustomX509TrustManager",
            "BadHostnameVerifier",
            // At rest.
            "AllowBackup",
            "WorldReadableFiles",
            "WorldWriteableFiles",
            "HardcodedDebugMode",
            // Form semantics, at zero as of this list. Fatal because the pile they were in is how
            // an email client ends up shipping controls TalkBack cannot name: 62 of these sat as
            // warnings under 156 KTX suggestions, which is the same as not reporting them.
            "Autofill",
            "ContentDescription",
            "HardcodedText",
            "LabelFor",
            "SetTextI18n",
            "TextFields",
        )
        disable += listOf(
            // `commit()` over `apply()` is deliberate and load-bearing throughout the security
            // package: an async flush that has not landed when the process dies is an unlimited-
            // guess bypass for the failed-attempt counter. See AppLockStore's KDoc.
            "ApplySharedPref",
        )
    }

    buildTypes {
        debug {
            // Screenshot capture, opt-in per invocation: `./gradlew :app:assembleDebug
            // -PallowScreenshots=true`. Read at configuration time so the value is a plain Boolean
            // by the time the configuration cache serializes this block.
            val allowScreenshots = project.findProperty("allowScreenshots") == "true"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", allowScreenshots.toString())
            // Extra KyAuth signing-cert SHA-256 for a debug-signed KyAuth; see signon/AuthenticatorPin.
            val debugKyAuthCert = providers.gradleProperty("kypostDebugKyAuthCert").orNull.orEmpty()
            require(debugKyAuthCert.isEmpty() || Regex("[0-9a-f]{64}").matches(debugKyAuthCert)) {
                "kypostDebugKyAuthCert must be exactly 64 lowercase hex characters (a SHA-256 digest)"
            }
            buildConfigField("String", "DEBUG_KYAUTH_CERT", "\"$debugKyAuthCert\"")
        }
        release {
            ndk {
                debugSymbolLevel = "FULL"
            }
            // Rules live in proguard-rules.pro, and ci.yml asserts that R8 actually renamed most of
            // the app — a keep rule that over-matches does not fail a build, it silently ships an
            // unobfuscated binary on a green run.
            optimization {
                enable = true
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (signingMaterial != null) {
                signingConfig = signingConfigs.getByName("release")
            }
            // The missing-signing-material check is NOT here — see the task guard below.
        }
    }

    buildFeatures {
        buildConfig = true
        // Required for the resValue("string", "contact_account_type", …) call above.
        resValues = true
    }
    testOptions {
        unitTests {
            // OFF: unmocked android.* throws. src/test/java/android/util/Log.java restores logging.
            isReturnDefaultValues = false
        }
    }
    packaging {
        resources {
            excludes += "META-INF/NOTICE.md"
            excludes += "META-INF/LICENSE.md"
        }
        // Every bundled .so ships pre-stripped. AGP re-strips only where an NDK is installed
        // (GitHub runners, not F-Droid's buildserver), which rewrites .shstrtab and breaks the
        // reproducible F-Droid build.
        jniLibs.keepDebugSymbols += "**/*.so"
    }
    // An opaque blob encrypted to Google, carried in the signing block that F-Droid copies onto
    // its own build of our APK. Only Play reads it, and Play still gets it through the bundle.
    dependenciesInfo {
        includeInApk = false
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    sourceSets {
        // Room's MigrationTestHelper (used by the androidTest MigrationTest) reads exported
        // schema JSON from assets at runtime.
        getByName("androidTest").assets.directories += "$projectDir/schemas"
    }

}

// Play is exclusive to Krotri. Both brands ship on GitHub and F-Droid.
androidComponents.beforeVariants { variantBuilder ->
    val brand = variantBuilder.productFlavors.firstOrNull { it.first == "brand" }?.second
    val channel = variantBuilder.productFlavors.firstOrNull { it.first == "channel" }?.second
    if (brand == "ky" && channel == "play") {
        variantBuilder.enable = false
    }
}

// The google-services plugin is applied to the whole module, but its work is per variant, and
// every non-Play variant (krotriGithub, krotriFdroid, kyGithub, kyFdroid) must be Google-free: app/google-services.json
// is gitignored, and only krotriPlay carries Firebase. Disabled per non-Play variant rather than
// dropped from the plugins block so krotriPlay still fails loudly on a missing google-services.json.
val expectedGoogleServicesTaskNames = mutableListOf<String>()

androidComponents.onVariants { variant ->
    val channel = variant.productFlavors.first { it.first == "channel" }.second
    if (channel == "play") return@onVariants
    val taskName = "process${variant.name.replaceFirstChar { it.uppercase() }}GoogleServices"
    expectedGoogleServicesTaskNames += taskName
    tasks.matching { it.name == taskName }.configureEach { enabled = false }
}

// Same reasoning as the release-packaging gate below: a task this build disables by name is gone
// the moment the plugin renames it, and a silently re-enabled Google config step on a non-Play
// variant is exactly what nobody would notice on a green build.
afterEvaluate {
    val missing = expectedGoogleServicesTaskNames.filterNot { it in tasks.names }
    if (missing.isNotEmpty()) {
        throw GradleException(
            "Expected google-services task(s) not found: $missing. Non-Play variants disable them " +
                "by name; if the plugin renamed them, a Google-free variant is building Google configuration again.",
        )
    }
}

// Gate on the tasks that emit a signable artifact, never on gradle.startParameter.taskNames.
// One release variant's real names are `package<VariantName>` (APK) and `sign<VariantName>Bundle`
// (AAB) — with the channel flavor dimension that is one pair per flavor: packagePlayRelease,
// packageGithubRelease, packageFdroidRelease, and the sign*ReleaseBundle equivalents. VariantName
// comes from AGP's own variant, not a guessed string, so this cannot go stale the way a hardcoded
// "packageRelease"/"signReleaseBundle" pair did the moment a second flavor existed. Matched
// exactly, same as before: `package<VariantName>Resources` (a resource-merge step in the
// *compile* chain), `-Bundle`, `-UniversalApk`, and `signingConfigWriter<VariantName>` are all
// different task names and must stay untouched — catching one of those would fail release
// compilation rather than only artifact production.
// Names this gate depends on existing, checked below once AGP has finished registering tasks.
val expectedReleasePackagingTaskNames = mutableListOf<String>()

androidComponents.onVariants { variant ->
    if (variant.buildType != "release") return@onVariants
    val variantName = variant.name.replaceFirstChar { it.uppercase() }
    expectedReleasePackagingTaskNames += "package$variantName"
    expectedReleasePackagingTaskNames += "sign${variantName}Bundle"
    tasks.matching { it.name == "package$variantName" || it.name == "sign${variantName}Bundle" }.configureEach {
        // The secrets check runs HERE, not only in CI. On a developer machine keystore.properties is
        // gitignored, so no CI job can see it — which made "CI fails on this" true and useless: a
        // password could sit in the working tree indefinitely behind nothing but a build warning.
        // Gated on release packaging rather than preBuild so the debug loop is unaffected and the
        // refusal lands at the moment the password is actually about to be used.
        dependsOn("checkSigningSecretsAreNotInTheTree")
        // Resolved at configuration time and captured below as a plain Boolean. Referencing
        // `keystorePropertiesFile` from inside doFirst instead makes the action hold a reference to the
        // build script, which the configuration cache cannot serialize.
        // kyFdroid is exempt: main F-Droid builds it from source with no key, then checks the unsigned
        // APK against release.yml's signed one, so refusing there failed F-Droid's build. The secrets
        // check above still runs for it. krotriPlay, krotriGithub, kyGithub, and krotriFdroid are signed by us
        // (or built explicitly unsigned with -PkypostUnsignedRelease=true for the separated signing job).
        val allowUnsignedRelease = providers.gradleProperty("kypostUnsignedRelease").orNull == "true"
        val signingMaterialPresent =
            signingMaterial != null || variant.flavorName == "kyFdroid" || allowUnsignedRelease
        doFirst {
            if (!signingMaterialPresent) {
                throw GradleException(
                    "No signing material: a release variant cannot be signed. Set KYPOST_KEYSTORE, " +
                        "KYPOST_STORE_PASSWORD, KYPOST_KEY_ALIAS and KYPOST_KEY_PASSWORD (see " +
                        "keystore.properties.example), or build only the debug variant.",
                )
            }
        }
    }
}

// The gate above is only as good as the task names it matches. If AGP ever renames
// `package<VariantName>` or `sign<VariantName>Bundle`, tasks.matching(...) above silently matches
// nothing and the whole signing gate is gone on a green build — the exact failure mode that
// motivated moving off a hardcoded "packageRelease"/"signReleaseBundle" pair in the first place.
// Checked once every task is registered, so a rename fails the build loudly instead of quietly.
// tasks.names is a name index and does not realize a lazily-registered task, so this is free.
afterEvaluate {
    val missing = expectedReleasePackagingTaskNames.filterNot { it in tasks.names }
    if (missing.isNotEmpty()) {
        throw GradleException(
            "Expected release packaging task(s) not found: $missing. The signing-material gate " +
                "above matches tasks by these names and does nothing if they are wrong — see the " +
                "comment above androidComponents.onVariants that registers them.",
        )
    }
}

/** Every component the merged manifest is allowed to export, and why. Lint has no check for an
 *  exported activity, and no lint check reads the *merged* manifest at all — where a dependency
 *  bump can add an exported component this project's own manifest never mentions. */
val allowedExportedComponents = setOf(
    // The launcher.
    "org.kysecurity.mail.MainActivity",
    // The default email client surface.
    "org.kysecurity.mail.ComposeActivity",
    // The kypost://native-pair forwarder; deliberately thin. See PushPairingLinkActivity.
    "org.kysecurity.mail.push.PushPairingLinkActivity",
    // Third-party, and reachable only by a caller holding the platform permission each declares.
    "androidx.work.impl.background.systemjob.SystemJobService",
    "androidx.work.impl.diagnostics.DiagnosticsReceiver",
    "androidx.profileinstaller.ProfileInstallReceiver",
    // UnifiedPush's distributor-facing surface: the route a distributor delivers a push through.
    "org.unifiedpush.android.connector.internal.MessagingReceiverImpl",
    "org.unifiedpush.android.connector.internal.RaiseToForegroundService",
)

/** Exported by the Firebase-carrying channels only.
 *
 *  Kept apart from the set above rather than merged into it because the gate is bidirectional: it
 *  fails on an allowlisted component the merged manifest does NOT export, which is what stops the
 *  list from quietly covering nothing. Merged, this entry would fail every fdroid build; dropped,
 *  it would stop being checked on play and github. Neither is what we want, so the allowlist is
 *  per-variant. */
val gmsExportedComponents = setOf(
    "com.google.firebase.iid.FirebaseInstanceIdReceiver",
)

/** Classes this app identifies by NAME at runtime, where R8 renaming one is silent: the comparison
 *  still compiles, still runs, and simply never matches again.
 *
 *  `EncryptedPrefs.isProtobufParseFailure` is the reason this gate exists. It decides whether an
 *  unreadable encrypted store is repaired or the app refuses to open it, by comparing
 *  `javaClass.simpleName` against a literal. Obfuscated, the literal could not match, so only the
 *  debug build could ever heal a store — and its unit test could not see that, because the test
 *  declares a stand-in class of its own with the same name. */
val runtimeMatchedClassNames = setOf(
    "com.google.crypto.tink.shaded.protobuf.InvalidProtocolBufferException",
    // Named as strings in jakarta.mail's META-INF/mailcap and loaded by MailcapCommandMap, so no
    // bytecode references them and R8 deleted all five. Without them jakarta.activation falls back
    // to DataSourceDataContentHandler, whose getContent() answers an InputStream rather than a
    // String or a MimeMultipart — so PgpMimeReader found neither an html nor a plain part and
    // every decrypted message in a release build ended as "could not be read once decrypted".
    // MimeContentHandlersTest keeps this list level with what mailcap actually declares.
    "org.eclipse.angus.mail.handlers.text_plain",
    "org.eclipse.angus.mail.handlers.text_html",
    "org.eclipse.angus.mail.handlers.text_xml",
    "org.eclipse.angus.mail.handlers.multipart_mixed",
    "org.eclipse.angus.mail.handlers.message_rfc822",
)

androidComponents.onVariants { variant ->
    val brand = variant.productFlavors.first { it.first == "brand" }.second
    val channel = variant.productFlavors.first { it.first == "channel" }.second

    // Keep main F-Droid (kyFdroid) on org.kysecurity.mail.fdroid and give Krotri's own F-Droid
    // repo (krotriFdroid) a distinct applicationId so the two F-Droid repos never collide.
    if (brand == "krotri" && channel == "fdroid") {
        variant.applicationId.set("org.kysecurity.mail.krotri.fdroid")
    }

    // Preserve the existing .github install and update path for Krotri.
    if (brand == "ky" && channel == "github") {
        variant.applicationId.set("org.kysecurity.mail.ky.github")
    }

    if (brand == "krotri") {
        val staging = variant.buildType == "debug" && providers.gradleProperty("mailStaging").orNull == "true"
        variant.manifestPlaceholders.put("mailCallbackHost", if (staging) "mail.staging.krotri.app" else "mail.krotri.app")
        if (staging) {
            val suffix = when (channel) {
                "fdroid" -> ".krotri.fdroid"
                "github" -> ".github"
                else -> ""
            }
            variant.applicationId.set("org.kysecurity.mail$suffix.staging")
        }
    }

    // Derived, not a literal per flavor: a hand-typed literal can drift from applicationId
    // without the build noticing, and DeviceContactAccount.ACCOUNT_TYPE computes exactly this
    // string from BuildConfig.APPLICATION_ID at runtime. See the resValue comment in defaultConfig.
    variant.resValues.put(
        variant.makeResValueKey("string", "contact_account_type"),
        variant.applicationId.map { ResValue("$it.contacts") },
    )

    val variantBrandTokens = if (brand == "krotri") krotriBrandTokens else kyBrandTokens
    val brandStrings = tasks.register<BrandStrings>("generate${variant.name.replaceFirstChar { it.uppercase() }}BrandStrings") {
        template.set(layout.projectDirectory.file("src/main/brand-strings.xml"))
        tokens.set(variantBrandTokens + ("channel" to channelLabelSuffix.getValue(channel)))
    }
    variant.sources.res?.addGeneratedSourceDirectory(brandStrings, BrandStrings::outputDir)

    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    // Resolved here, at configuration time, into a plain Set the task action captures — the
    // action must not reference `variant` or it cannot be serialized to the configuration cache.
    // The callback consumes only a live, state-matched handoff and checks the full binding.
    val callbacks = if (brand == "krotri") setOf("org.kysecurity.mail.hosted.HostedCallbackActivity") else emptySet()
    val allowed = allowedExportedComponents + callbacks +
        if (channel == "play") gmsExportedComponents else emptySet()
    val gate = tasks.register("checkExportedComponents${variant.name.replaceFirstChar { it.uppercase() }}") {
        description = "Fails if the merged manifest exports a component outside the allowlist."
        inputs.file(mergedManifest).withPropertyName("mergedManifest")
        // No project references inside: this action has to survive configuration-cache serialization.
        doLast {
            val android = "http://schemas.android.com/apk/res/android"
            val root = javax.xml.parsers.DocumentBuilderFactory.newInstance()
                .apply { isNamespaceAware = true }
                .newDocumentBuilder()
                .parse(mergedManifest.get().asFile)
                .documentElement
            val exported = listOf("activity", "activity-alias", "service", "receiver", "provider")
                .flatMap { tag ->
                    val nodes = root.getElementsByTagName(tag)
                    (0 until nodes.length).map { nodes.item(it) as org.w3c.dom.Element }
                }
                .filter { it.getAttributeNS(android, "exported") == "true" }
                .map { it.getAttributeNS(android, "name") }
                .toSortedSet()
            val unexpected = exported - allowed
            if (unexpected.isNotEmpty()) {
                throw GradleException(
                    "The merged manifest exports components that are not on the allowlist: " +
                        "$unexpected. Every exported component is attack surface reachable by any " +
                        "other app on the device. Set android:exported=\"false\", or add it to " +
                        "allowedExportedComponents in app/build.gradle.kts with the reason it is safe.",
                )
            }
            // A stale entry is a gate that has quietly stopped covering anything.
            val vanished = allowed - exported
            if (vanished.isNotEmpty()) {
                throw GradleException(
                    "allowedExportedComponents lists components the merged manifest no longer " +
                        "exports: $vanished. Remove them.",
                )
            }
        }
    }
    val variantName = variant.name.replaceFirstChar { it.uppercase() }

    // Reads the mapping R8 actually emitted, not the rules we asked for: a -keep rule that matches
    // nothing — because the library moved the class — is written exactly like one that works.
    val mappingFile = variant.artifacts.get(SingleArtifact.OBFUSCATION_MAPPING_FILE)
    val names = runtimeMatchedClassNames
    val nameGate = tasks.register("checkRuntimeMatchedClassNames$variantName") {
        description = "Fails if R8 renamed a class this app matches by name at runtime."
        inputs.file(mappingFile).withPropertyName("mappingFile").optional(true)
        doLast {
            // Absent on an unminified variant, where there is nothing to rename.
            val file = mappingFile.orNull?.asFile?.takeIf { it.exists() } ?: return@doLast
            // Class lines are unindented and end in ':'; member lines are indented.
            val renamedTo = file.readLines()
                .filter { it.isNotEmpty() && !it[0].isWhitespace() && it.endsWith(":") && " -> " in it }
                .associate { line ->
                    val parts = line.removeSuffix(":").split(" -> ")
                    parts[0] to parts[1]
                }
            val broken = names.mapNotNull { name ->
                when (val to = renamedTo[name]) {
                    null -> "$name is absent from the mapping — R8 shrank it away, or the library " +
                        "moved it. Either way nothing can load it by that name at runtime"
                    name -> null
                    else -> "$name was renamed to '$to', so a runtime match on its simple name " +
                        "silently never fires"
                }
            }
            if (broken.isNotEmpty()) {
                throw GradleException(
                    "R8 broke a class name this app compares at runtime:\n" +
                        broken.joinToString("\n") { "  - $it" } +
                        "\nAdd a -keepnames rule in proguard-rules.pro, or stop matching on the " +
                        "name. See runtimeMatchedClassNames in app/build.gradle.kts.",
                )
            }
        }
    }

    // Every task that can emit an installable artifact. NOT `check`: CI does not run it, so
    // hanging this gate there alone would have been the same nothing the lint entry was.
    listOf("assemble$variantName", "bundle$variantName").forEach { producer ->
        tasks.matching { it.name == producer }.configureEach { dependsOn(gate, nameGate) }
    }
}

// Google/Firebase dependencies extend ONLY into playImplementation so krotriGithub, krotriFdroid,
// kyGithub and kyFdroid provably cannot resolve them.
val gmsImplementation = configurations.create("gmsImplementation")
configurations.named("playImplementation") { extendsFrom(gmsImplementation) }

// PairingChooserIsLegibleTest reads the manifest and the flavors' strings.xml at run time, and
// neither is on the unit-test classpath — so Gradle saw no reason to re-run it when they changed
// and the task reported UP-TO-DATE. A gate that does not run when its subject changes is not a
// gate: adding android:label to the pairing forwarder passed cleanly until these were declared.
tasks.withType<Test>().configureEach {
    // FixtureProvenanceTest compares the instrumentation copies with the pinned JVM fixtures.
    inputs.dir("src/androidTest/resources/kypost-server/pqc")
        .withPropertyName("pqcDeviceFixtures").withPathSensitivity(PathSensitivity.RELATIVE)
    // JUnit 5 for Jazzer's @FuzzTest; every existing JUnit 4 test runs on the vintage engine.
    useJUnitPlatform()
    inputs.files(
        "src/main/AndroidManifest.xml",
        "src/main/res/values/strings.xml",
        "src/main/brand-strings.xml",
        "build.gradle.kts",
    ).withPropertyName("pairingChooserLabelSources")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    // BrandTest reads the vendored brand config and the store listing.
    inputs.files(rootProject.fileTree("brand"), rootProject.fileTree("fastlane/metadata"))
        .withPropertyName("brandSources")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    // Same gap for KeyboardPrivacyTest and LayoutVariantIdsTest, which read every layout XML.
    inputs.files(fileTree("src/main/res") { include("layout*/*.xml") })
        .withPropertyName("layoutXml")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    // And for KeyboardPrivacyTest's code rule: a comment-only edit leaves the bytecode unchanged.
    inputs.files(fileTree("src/main/java") { include("**/*.kt") })
        .withPropertyName("mainKotlinSources")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    // org.gradle.caching restores compile outputs, never a test verdict: the next test to read an
    // undeclared file would pass from the cache without running.
    outputs.doNotCacheIf("test verdicts always come from a real run") { true }
}

// Pre-resolves UTP and external instrumentation dependencies in ci-unit so setup-gradle caches
// them on main; without this, all four read-only emulator legs hit Maven Central at once (429).
tasks.register("resolveInstrumentedDependencies") {
    group = "verification"
    description = "Resolves UTP and external instrumentation dependencies into the Gradle cache."
    val files = objects.fileCollection()
    val utpConfigs = objects.listProperty(String::class.java)
    configurations.matching { cfg ->
        cfg.isCanBeResolved && (
            cfg.name.contains("unified-test-platform") ||
                cfg.name == "krotriPlayDebugAndroidTestCompileClasspath" ||
                cfg.name == "krotriPlayDebugAndroidTestRuntimeClasspath" ||
                cfg.name == "kyFdroidDebugAndroidTestCompileClasspath" ||
                cfg.name == "kyFdroidDebugAndroidTestRuntimeClasspath"
            )
    }.configureEach {
        if (name.contains("unified-test-platform")) {
            utpConfigs.add(name)
        }
        // Filter to external Maven modules so AGP's internal :app variants are not resolved here.
        files.from(
            incoming.artifactView {
                componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
            }.files,
        )
    }
    doLast {
        val matchedUtp = utpConfigs.get()
        require(matchedUtp.isNotEmpty()) { "Expected at least one unified-test-platform configuration to match" }
        val resolved = files.files
        require(resolved.isNotEmpty()) { "Expected UTP/androidTest artifacts to resolve, got 0" }
        logger.lifecycle("Resolved {} external instrumentation/UTP artifacts across {} UTP configs: {}", resolved.size, matchedUtp.size, matchedUtp.sorted())
    }
}

dependencies {
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.kotlinx.coroutines.android)
    // Apache-2 itself, but it pulls com.google.android.gms:play-services-tasks, so it belongs
    // with the rest of the Google surface rather than in the shared configuration.
    gmsImplementation(libs.kotlinx.coroutines.play.services)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.security.crypto)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    gmsImplementation(platform(libs.firebase.bom))
    gmsImplementation(libs.firebase.messaging)
    implementation(libs.unifiedpush.connector) {
        // tink and tink-android both ship com.google.crypto.tink.*; never configurations.all.
        exclude(group = "com.google.crypto.tink", module = "tink")
    }
    // Use the same in-process QR scanner in every build.
    implementation(libs.zxing.android.embedded)
    implementation(libs.zxing.core)
    implementation(libs.rich.html.editor)
    // Sanitizes sender HTML before it is quoted into the JavaScript-enabled compose WebView.
    implementation(libs.jsoup)

    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.core.ktx)
    implementation(libs.material)
    implementation(libs.androidx.recyclerview)
    implementation(libs.androidx.cardview)
    implementation(libs.androidx.swiperefreshlayout)
    implementation(libs.angus.mail)
    implementation(libs.bouncycastle.bcpg)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    // Encryption at rest for kypost_mail.db: message bodies, contacts and PGP key material.
    implementation(libs.sqlcipher.android)
    ksp(libs.androidx.room.compiler)
    implementation(libs.androidx.window)
    implementation(libs.androidx.startup.runtime)

    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
    // Fuzz tests (CalendarInviteFuzzTest). A plain test run replays their seed corpus; see
    // src/test/AGENTS.md for a real fuzzing run.
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.vintage.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.room.runtime)
    androidTestImplementation(libs.androidx.room.testing)
    // Test-only, and the same shape as room-testing above. Without it a WorkManager test would have
    // to enqueue against the real scheduler, which would actually run the worker — a real network
    // call carrying this device's credential, from a test.
    androidTestImplementation(libs.androidx.work.testing)

    // Lint's own classpath; same floors and reasoning as the buildscript block in ../build.gradle.kts.
    constraints {
        "androidLintTool"("org.bouncycastle:bcprov-jdk18on:1.87")
        "androidLintTool"("org.bouncycastle:bcpkix-jdk18on:1.87")
        "androidLintTool"("org.bouncycastle:bcutil-jdk18on:1.87")
        "androidLintTool"("org.apache.commons:commons-lang3:3.22.0")
        "androidLintTool"("org.apache.httpcomponents:httpclient:4.5.14")
        "androidLintTool"("com.google.guava:guava:33.8.0-jre")
        // Room's annotation processor asks for guava 33.2.1-jre (GHSA-xxph-c9ww-hj94, < 33.7.2).
        // Build-time only: guava is not on any runtime classpath, so it never reaches the APK.
        ksp("com.google.guava:guava:33.8.0-jre")
    }
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
}
