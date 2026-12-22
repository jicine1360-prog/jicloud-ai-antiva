plugins {
    id("com.android.application")
}

android {
    namespace = "com.jicloud.aiantiva"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.jicloud.aiantiva"
        minSdk = 26
        targetSdk = 34
        versionCode = 2
        versionName = "0.1.1"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
