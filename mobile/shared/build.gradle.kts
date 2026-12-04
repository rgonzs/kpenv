plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}
kotlin {
    android {
        namespace = "dev.kpenv.protocol"
        compileSdk = 36
        minSdk = 30
    }
    jvm()
    // Enable native targets with -PenableIos=true once the Apple toolchain is ready.
    if (providers.gradleProperty("enableIos").orNull == "true") {
        iosArm64()
        iosSimulatorArm64()
    }
    sourceSets {
        commonMain.dependencies { api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1") }
        getByName("jvmTest").resources.srcDir("../../docs/protocol")
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}
