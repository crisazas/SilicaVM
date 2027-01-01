// SPDX-License-Identifier: GPL-3.0-only
package org.silicavm.app.model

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
    val kvmReady: Boolean = false,
    val kgslReady: Boolean = false,
    val maliReady: Boolean = false,
    val drmReady: Boolean = false,
    val touchDev: String = "",
    val crosvmStaged: Boolean = false,
    val ctlStaged: Boolean = false,
    val crosvmVersion: String = "not-staged",
    val vmRunning: Boolean = false,
    val activeInstance: String = "",
    val ksuHugepageInstalled: Boolean = false,
    val ksuHugepageStaged: Boolean = false,
    val modules: HostModules = HostModules(),
    val memory: HostMemory = HostMemory(),
    val batteryTempDeciC: Int = 0,
)

data class StealthAuditReport(
    val overall: String = "unknown",
    val dtbClean: String = "unknown",
    val dtbForbiddenHits: Int = 0,
    val avbSuccess: Boolean = false,
    val selinuxEnforcing: Boolean = false,
    val verifiedBootGreen: Boolean = false,
    val nativeUfs: Boolean = false,
    val nativeTouch: Boolean = false,
    val nativeGpuKgsl: Boolean = false,
    val gpuExecErrors: Int = 0,
    val ubwcDrmCommits: Int = 0,
    val dsiDmaTimeouts: Int = 0,
)

data class StrongBoxProbeReport(
    val ok: Boolean = false,
    val strongboxAvailable: Boolean = false,
    val strongboxName: String = "",
    val strongboxAttestOk: Boolean = false,
    val strongboxSignOk: Boolean = false,
    val strongboxCerts: Int = 0,
    val teeAvailable: Boolean = false,
    val teeName: String = "",
    val teeAttestOk: Boolean = false,
    val teeSignOk: Boolean = false,
    val teeCerts: Int = 0,
)

/** Shared read-only base OEM image managed by `silicavm-ctl images`. */
data class BaseImageInfo(
    val id: String,
    val name: String,
    val oem: String,
    val platform: String,
    val model: String,
    val socSku: String,
    val hardwareSku: String,
    val androidVersion: Int,
    val width: Int,
    val height: Int,
    val refreshHz: Int,
    val baseLogicalBytes: Long,
    val baseDiskBytes: Long,
    val ready: Boolean,
    val instanceCount: Int,
)

/** Isolated per-instance SilicaCoW container managed by `silicavm-ctl instances`. */
data class ContainerInstance(
    val id: String,
    val name: String,
    val imageId: String,
    val imageName: String,
    val imageModel: String,
    val oem: String,
    val platform: String,
    val androidVersion: Int,
    val width: Int,
    val height: Int,
    val refreshHz: Int,
    val storageGb: Int,
    val identitySeed: Long,
    val serial: String,
    val ufsSerial: String = "",
    val wifiMac: String = "",
    val btMac: String = "",
    val imei: String = "",
    val imei2: String = "",
    val androidId: String = "",
    val drmId: String = "",
    val vcpus: Int,
    val thermalProfile: String,
    val strongboxMode: String,
    val keyboxPath: String = "",
    val overlayDiskBytes: Long,
    val overlayLogicalBytes: Long,
    val ready: Boolean,
    val running: Boolean,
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
