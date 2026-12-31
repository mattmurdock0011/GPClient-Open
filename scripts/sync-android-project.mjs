#!/usr/bin/env node
/**
 * Syncs tracked Android VPN/UI/SMS Kotlin sources, resources, manifest, ProGuard rules,
 * and Gradle signing/SDK config from `src-tauri/android-vpn-src/` into `src-tauri/gen/android/`.
 * Used by GitHub Actions CI after `npx tauri android init --ci` and safe to run locally.
 */
import fs from "node:fs";
import path from "node:path";

const isPlayStoreBuild =
  process.argv.includes("--play-store") || process.env.GPCLIENT_PLAY_STORE === "1";

const root = process.cwd();
const srcDir = path.join(root, "src-tauri", "android-vpn-src");
const genRoot = path.join(root, "src-tauri", "gen", "android");
const appDir = path.join(genRoot, "app");
const javaDest = path.join(appDir, "src", "main", "java", "org", "gpclientopen", "desktop");
const resDest = path.join(appDir, "src", "main", "res");

if (!fs.existsSync(appDir)) {
  console.error("Missing src-tauri/gen/android/app — run `npx tauri android init --ci` first.");
  process.exit(1);
}

fs.mkdirSync(javaDest, { recursive: true });
for (const file of fs.readdirSync(srcDir)) {
  if (file.endsWith(".kt")) {
    fs.copyFileSync(path.join(srcDir, file), path.join(javaDest, file));
  }
}

for (const [from, to] of [
  ["proguard-rules.pro", path.join(appDir, "proguard-rules.pro")],
  [path.join("res", "drawable", "ic_qs_vpn.xml"), path.join(resDest, "drawable", "ic_qs_vpn.xml")],
  [path.join("res", "xml", "data_extraction_rules.xml"), path.join(resDest, "xml", "data_extraction_rules.xml")],
  [path.join("res", "xml", "file_paths.xml"), path.join(resDest, "xml", "file_paths.xml")],
  [path.join("res", "values", "themes.xml"), path.join(resDest, "values", "themes.xml")],
  [path.join("res", "values-night", "themes.xml"), path.join(resDest, "values-night", "themes.xml")],
]) {
  const srcPath = path.join(srcDir, from);
  if (fs.existsSync(srcPath)) {
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(srcPath, to);
  }
}

// Sync AndroidManifest.xml (omitting REQUEST_INSTALL_PACKAGES for Google Play AAB builds)
const manifestSrc = path.join(srcDir, "AndroidManifest.xml");
const manifestDest = path.join(appDir, "src", "main", "AndroidManifest.xml");
if (fs.existsSync(manifestSrc)) {
  let manifestXml = fs.readFileSync(manifestSrc, "utf8");
  if (isPlayStoreBuild) {
    manifestXml = manifestXml.replace(
      /^[ \t]*<uses-permission\s+android:name="android\.permission\.REQUEST_INSTALL_PACKAGES"\s*\/>\r?\n?/gm,
      ""
    );
  }
  fs.mkdirSync(path.dirname(manifestDest), { recursive: true });
  fs.writeFileSync(manifestDest, manifestXml, "utf8");
}

// Sync custom Android launcher icons (mipmap-* and ic_launcher_background.xml) from src-tauri/icons/android
const androidIconsDir = path.join(root, "src-tauri", "icons", "android");
if (fs.existsSync(androidIconsDir)) {
  const copyDirRecursive = (src, dest) => {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      const s = path.join(src, entry.name);
      const d = path.join(dest, entry.name);
      if (entry.isDirectory()) {
        copyDirRecursive(s, d);
      } else {
        fs.copyFileSync(s, d);
      }
    }
  };
  copyDirRecursive(androidIconsDir, resDest);
}

const tauriConfPath = path.join(root, "src-tauri", "tauri.conf.json");
const tauriConf = fs.existsSync(tauriConfPath)
  ? JSON.parse(fs.readFileSync(tauriConfPath, "utf8"))
  : {};
const fallbackVersionName = String(tauriConf.version || "1.9.13");
const verParts = fallbackVersionName.split(".").map((n) => Number.parseInt(n, 10) || 0);
// Match Tauri v2 CLI Android versionCode formula: major * 1_000_000 + minor * 1_000 + patch
const fallbackVersionCode = String(
  (verParts[0] || 0) * 1_000_000 + (verParts[1] || 0) * 1_000 + (verParts[2] || 0)
);

const buildGradlePath = path.join(appDir, "build.gradle.kts");
const buildGradle = `import com.android.build.api.dsl.ApplicationExtension
import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

val keystoreProperties = Properties().apply {
    val propFile = rootProject.file("keystore.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

extensions.configure<ApplicationExtension> {
    compileSdk = 36
    namespace = "org.gpclientopen.desktop"
    defaultConfig {
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        applicationId = "org.gpclientopen.desktop"
        minSdk = 26
        targetSdk = 35
        versionCode = tauriProperties.getProperty("tauri.android.versionCode", "${fallbackVersionCode}").toInt()
        versionName = tauriProperties.getProperty("tauri.android.versionName", "${fallbackVersionName}")
        buildConfigField("boolean", "SELF_UPDATE_ENABLED", "${isPlayStoreBuild ? "false" : "true"}")
    }
    signingConfigs {
        if (keystoreProperties.getProperty("storeFile") != null) {
            create("release") {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
            packaging {
                jniLibs.keepDebugSymbols.add("*/arm64-v8a/*.so")
                jniLibs.keepDebugSymbols.add("*/armeabi-v7a/*.so")
                jniLibs.keepDebugSymbols.add("*/x86/*.so")
                jniLibs.keepDebugSymbols.add("*/x86_64/*.so")
            }
        }
        getByName("release") {
            if (signingConfigs.findByName("release") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
            optimization {
               enable = true
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                *fileTree(".") {
                  include("**/*.pro")
                  exclude("build/**")
                }.files.toTypedArray()
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

rust {
    rootDirRel = "../../../"
}

dependencies {
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("com.google.android.gms:play-services-auth-api-phone:18.2.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.4")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.0")
}

apply(from = file("tauri.build.gradle.kts"))
`;
fs.writeFileSync(buildGradlePath, buildGradle, "utf8");

const gradlePropsPath = path.join(genRoot, "gradle.properties");
if (fs.existsSync(gradlePropsPath)) {
  let props = fs.readFileSync(gradlePropsPath, "utf8");
  if (!props.includes("android.sync.suppressAgpWarnings=")) {
    props = props.trimEnd() + "\nandroid.sync.suppressAgpWarnings=UNSUPPORTED_PROJECT_OPTION_USE,DEPRECATED_DSL\n";
    fs.writeFileSync(gradlePropsPath, props, "utf8");
  }
}

console.log(
  `Synced Android VPN sources, manifest (${isPlayStoreBuild ? "play-store" : "direct-apk"}), resources, ProGuard, and Gradle config.`
);
