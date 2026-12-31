// SPDX-License-Identifier: GPL-3.0-only
package org.androidemulator.app.model

data class HostModules(
    val ghHugepageReserve: Boolean = false,
    val gunyahHostShare: Boolean = false,
    val ghUnmovable: Boolean = false,
    val udmabuf: Boolean = false,
)

data class HostMemory(
    val totalMb: Int = 0,
    val availableMb: Int = 0,
    val cmaTotalMb: Int = 0,
    val hugepagePoolMb: Int = 0,
    val autoGuestMb: Int = 0,
    val maxGuestMb: Int = 9216,
    val hostReserveMb: Int = 1792,
    val coalesceMb: Int = 1024,
    val parcelMb: Int = 512,
)

data class HostStatus(
    val model: String = "Unknown",
    val device: String = "unknown",
    val soc: String = "unknown",
    val androidVersion: String = "?",
    val securityPatch: String = "?",
    val kernel: String = "?",
    val verifiedBoot: String = "unknown",
    val bootloaderState: String = "unknown",
    val rootActive: Boolean = false,
    val gunyahReady: Boolean = false,
    val kgslReady: Boolean = false,
    val crosvmStaged: Boolean = false,
    val crosvmVersion: String = "not-staged",
    val vmRunning: Boolean = false,
    val ksuHugepageInstalled: Boolean = false,
    val ksuHugepageStaged: Boolean = false,
    val modules: HostModules = HostModules(),
    val memory: HostMemory = HostMemory(),
    val batteryTempDeciC: Int = 0,
)

data class GuestProfile(
    val id: String,
    val marketingName: String,
    val oem: String,
    val model: String,
    val codename: String,
    val androidVersion: Int,
    val platform: String,
    val status: String,
    val stockUntouched: Boolean,
    val width: Int,
    val height: Int,
    val refreshHz: Int,
    val strongboxMode: String,
    val firmwareLocked: Boolean,
    val sameSiliconGpu: Boolean,
    val gpuBackend: String,
    val recommendedRamMb: Int,
)

enum class ThermalProfile(val cliValue: String) {
    AUTO("auto"),
    COOL("cool"),
    MAX("max"),
}

enum class ReturnMode(val cliValue: String) {
    REBOOT("reboot"),
    SOFT_REBOOT("soft-reboot"),
    FAST("fast"),
}

data class ReleaseUpdateInfo(
    val tagName: String,
    val versionName: String,
    val releaseNotes: String,
    val htmlUrl: String,
    val apkDownloadUrl: String?,
    val apkAssetName: String?,
    val sha256AssetUrl: String?,
)

sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data class UpToDate(val currentVersion: String) : UpdateUiState
    data class Available(val info: ReleaseUpdateInfo) : UpdateUiState
    data class Downloading(val info: ReleaseUpdateInfo, val percent: Int) : UpdateUiState
    data class Verifying(val info: ReleaseUpdateInfo) : UpdateUiState
    data class ReadyToInstall(val info: ReleaseUpdateInfo) : UpdateUiState
    data class Error(val message: String) : UpdateUiState
}
