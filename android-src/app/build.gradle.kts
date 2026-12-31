import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

// Signature release : lue depuis android/key.properties (créé par le workflow avec tes secrets GitHub).
val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("key.properties")
if (keystorePropertiesFile.exists()) {
    keystoreProperties.load(FileInputStream(keystorePropertiesFile))
}

android {
    namespace = "com.camervpn.com"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.camervpn.com"
        minSdk = 24
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        // APK « light » : ne garder que l'architecture demandée (Xray, hev, dnstt)
        val tp = project.findProperty("target-platform")?.toString()
        val abi = mapOf(
            "android-arm" to "armeabi-v7a", "android-arm64" to "arm64-v8a",
            "android-x86" to "x86", "android-x64" to "x86_64"
        )[tp]
        // Avec --split-per-abi, Flutter separe deja les APK : pas d'abiFilters (sinon conflit Gradle)
        val split = project.findProperty("split-per-abi")?.toString() == "true"
        if (abi != null && !split) ndk { abiFilters += abi }
    }

    signingConfigs {
        create("release") {
            if (keystorePropertiesFile.exists()) {
                keyAlias = keystoreProperties["keyAlias"] as String
                keyPassword = keystoreProperties["keyPassword"] as String
                storeFile = file(keystoreProperties["storeFile"] as String)
                storePassword = keystoreProperties["storePassword"] as String
            }
        }
    }

    buildTypes {
        release {
            signingConfig = if (keystorePropertiesFile.exists())
                signingConfigs.getByName("release") else signingConfigs.getByName("debug")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    packaging {
        jniLibs {
            // Nécessaire pour libv2ray (gomobile) et hev-socks5-tunnel
            useLegacyPackaging = true
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    // Moteur Xray (AndroidLibXrayLite), téléchargé par le workflow dans app/libs/
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))
    // Client SSH
    implementation("com.github.mwiede:jsch:2.28.10")
}

flutter {
    source = "../.."
}
