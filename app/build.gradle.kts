import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
}

// Optional release signing: if `bundl.jks` + `keystore.properties` are placed
// in the project root, both debug and release builds are signed with that
// keystore. If absent, the debug keystore is used for debug builds and the
// release build is left unsigned.
val keystorePropsFile = rootProject.file("keystore.properties")
val releaseKeystoreFile = rootProject.file("bundl.jks")
val hasReleaseKeystore = keystorePropsFile.exists() && releaseKeystoreFile.exists()
val keystoreProps = Properties()
if (hasReleaseKeystore) {
    keystorePropsFile.inputStream().use { keystoreProps.load(it) }
}

android {
    namespace = "com.pavit.bifrostlpe"
    ndkVersion = "28.2.13676358"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.pavit.bifrostlpe"
        minSdk = 30
        targetSdk = 33
        versionCode = 1
        versionName = "1.0"

        ndk {
            abiFilters += "armeabi-v7a"
        }

        externalNativeBuild {
            cmake {
                arguments += "-DANDROID_STL=none"
            }
        }
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = releaseKeystoreFile
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}
