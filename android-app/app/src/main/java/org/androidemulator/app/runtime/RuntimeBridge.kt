// SPDX-License-Identifier: GPL-3.0-only
package org.androidemulator.app.runtime

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.androidemulator.app.BuildConfig
import org.androidemulator.app.model.GuestProfile
import org.androidemulator.app.model.HostMemory
import org.androidemulator.app.model.HostModules
import org.androidemulator.app.model.HostStatus
import org.androidemulator.app.model.ReturnMode
import org.androidemulator.app.model.ThermalProfile
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader

data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
)

class RuntimeBridge(
    private val stageDir: String = BuildConfig.STAGE_DIR,
) {
    private suspend fun execSu(command: String): CommandResult = withContext(Dispatchers.IO) {
        try {
            val proc = ProcessBuilder("su", "-c", command).start()
            val stdout = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
            val stderr = BufferedReader(InputStreamReader(proc.errorStream)).use { it.readText() }
            val code = proc.waitFor()
            CommandResult(code, stdout.trim(), stderr.trim())
        } catch (e: Exception) {
            CommandResult(-1, "", e.message ?: "su execution failed")
        }
    }

    suspend fun fetchHostStatus(): Pair<HostStatus, String?> {
        val res = execSu("$stageDir/runtime.sh status --json")
        if (res.exitCode != 0 || res.stdout.isBlank()) {
            return HostStatus(rootActive = false) to (res.stderr.ifBlank { res.stdout })
        }
        return try {
            val root = JSONObject(res.stdout)
            val mods = root.optJSONObject("modules") ?: JSONObject()
            val mem = root.optJSONObject("memory") ?: JSONObject()
            val status = HostStatus(
                model = root.optString("model", "Unknown"),
                device = root.optString("device", "unknown"),
                soc = root.optString("soc", "unknown"),
                androidVersion = root.optString("android_version", "?"),
                securityPatch = root.optString("security_patch", "?"),
                kernel = root.optString("kernel", "?"),
                verifiedBoot = root.optString("verified_boot", "unknown"),
                bootloaderState = root.optString("bootloader_state", "unknown"),
                rootActive = root.optBoolean("root_active", false),
                gunyahReady = root.optBoolean("gunyah_ready", false),
                kgslReady = root.optBoolean("kgsl_ready", false),
                crosvmStaged = root.optBoolean("crosvm_staged", false),
                crosvmVersion = root.optString("crosvm_version", "not-staged"),
                vmRunning = root.optBoolean("vm_running", false),
                ksuHugepageInstalled = root.optBoolean("ksu_hugepage_installed", false),
                ksuHugepageStaged = root.optBoolean("ksu_hugepage_staged", false),
                modules = HostModules(
                    ghHugepageReserve = mods.optBoolean("gh_hugepage_reserve", false),
                    gunyahHostShare = mods.optBoolean("gunyah_host_share", false),
                    ghUnmovable = mods.optBoolean("gh_unmovable", false),
                    udmabuf = mods.optBoolean("udmabuf", false),
                ),
                memory = HostMemory(
                    totalMb = mem.optInt("total_mb", 0),
                    availableMb = mem.optInt("available_mb", 0),
                    cmaTotalMb = mem.optInt("cma_total_mb", 0),
                    hugepagePoolMb = mem.optInt("hugepage_pool_mb", 0),
                    autoGuestMb = mem.optInt("auto_guest_mb", mem.optInt("recommended_guest_mb", 0)),
                    maxGuestMb = mem.optInt("max_guest_mb", 9216),
                    hostReserveMb = mem.optInt("host_reserve_mb", 1792),
                    coalesceMb = mem.optInt("coalesce_mb", 1024),
                    parcelMb = mem.optInt("parcel_mb", 512),
                ),
                batteryTempDeciC = root.optInt("battery_temp_deci_c", 0),
            )
            status to null
        } catch (e: Exception) {
            HostStatus(rootActive = false) to (e.message ?: "JSON parse error")
        }
    }

    suspend fun fetchGuestProfiles(): List<GuestProfile> {
        val res = execSu("cat $stageDir/profiles-catalog.json")
        if (res.exitCode == 0 && res.stdout.isNotBlank()) {
            try {
                val root = JSONObject(res.stdout)
                val arr = root.getJSONArray("profiles")
                val list = mutableListOf<GuestProfile>()
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val disp = obj.optJSONObject("display") ?: JSONObject()
                    list.add(
                        GuestProfile(
                            id = obj.getString("id"),
                            marketingName = obj.getString("marketing_name"),
                            oem = obj.optString("oem", ""),
                            model = obj.optString("model", ""),
                            codename = obj.optString("codename", ""),
                            androidVersion = obj.optInt("android_version", 15),
                            platform = obj.optString("platform", "qcom-sm8750"),
                            status = obj.optString("status", "planned"),
                            stockUntouched = obj.optBoolean("stock_untouched", true),
                            width = disp.optInt("width", 1080),
                            height = disp.optInt("height", 2340),
                            refreshHz = disp.optInt("refresh_hz", 120),
                            strongboxMode = obj.optString("strongbox_mode", "emu-keybox"),
                            firmwareLocked = obj.optBoolean("firmware_locked", false),
                            sameSiliconGpu = obj.optBoolean("same_silicon_gpu", true),
                            gpuBackend = obj.optString("gpu_backend", "adreno-kgsl-proxy"),
                            recommendedRamMb = obj.optInt("recommended_ram_mb", 6144),
                        )
                    )
                }
                if (list.isNotEmpty()) return list
            } catch (_: Exception) {
                // Fall back to built-in catalog below
            }
        }
        return builtInFallbackProfiles()
    }

    suspend fun runSmokeTest(): CommandResult = execSu("$stageDir/runtime.sh smoke-test")

    suspend fun loadGkiModules(): CommandResult = execSu("$stageDir/runtime.sh load-mods")

    suspend fun installKsuHugepageModule(): CommandResult = execSu("$stageDir/runtime.sh install-ksu-hugepage")

    suspend fun startGuest(
        guestId: String,
        vcpus: Int,
        thermal: ThermalProfile,
        returnMode: ReturnMode,
    ): CommandResult = execSu(
        "$stageDir/runtime.sh start --guest $guestId --cpus $vcpus --thermal ${thermal.cliValue} --mode full --return-mode ${returnMode.cliValue}"
    )

    suspend fun stopGuest(): CommandResult = execSu("$stageDir/runtime.sh stop")

    private fun builtInFallbackProfiles(): List<GuestProfile> = listOf(
        GuestProfile(
            id = "sony-xperia-1-vii-stock",
            marketingName = "Sony Xperia 1 VII (Stock Untouched)",
            oem = "sony",
            model = "XQ-FS54",
            codename = "pdx256",
            androidVersion = 15,
            platform = "qcom-sm8750",
            status = "mvp-primary",
            stockUntouched = true,
            width = 1080,
            height = 2340,
            refreshHz = 120,
            strongboxMode = "emu-keybox",
            firmwareLocked = false,
            sameSiliconGpu = true,
            gpuBackend = "adreno-kgsl-proxy",
            recommendedRamMb = 6144,
        ),
        GuestProfile(
            id = "samsung-s25-stock",
            marketingName = "Samsung Galaxy S25 (Stock Untouched)",
            oem = "samsung",
            model = "SM-S931B",
            codename = "pa1q",
            androidVersion = 16,
            platform = "qcom-sm8750",
            status = "mvp-secondary",
            stockUntouched = true,
            width = 1080,
            height = 2340,
            refreshHz = 120,
            strongboxMode = "emu-keybox",
            firmwareLocked = false,
            sameSiliconGpu = true,
            gpuBackend = "adreno-kgsl-proxy",
            recommendedRamMb = 6144,
        ),
    )
}
