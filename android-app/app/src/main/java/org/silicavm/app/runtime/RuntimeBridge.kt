// SPDX-License-Identifier: GPL-3.0-only
package org.silicavm.app.runtime

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.silicavm.app.BuildConfig
import org.silicavm.app.model.BaseImageInfo
import org.silicavm.app.model.ContainerInstance
import org.silicavm.app.model.HostMemory
import org.silicavm.app.model.HostModules
import org.silicavm.app.model.HostStatus
import org.silicavm.app.model.ReturnMode
import org.silicavm.app.model.StealthAuditReport
import org.silicavm.app.model.StrongBoxProbeReport
import org.silicavm.app.model.ThermalProfile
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
    private fun shellQuote(arg: String): String = "'${arg.replace("'", "'\"'\"'")}'"

    private suspend fun execSu(command: String): CommandResult = withContext(Dispatchers.IO) {
        try {
            val proc = ProcessBuilder("su", "-c", command).start()
            val (stdout, stderr) = coroutineScope {
                val outDeferred = async {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                }
                val errDeferred = async {
                    BufferedReader(InputStreamReader(proc.errorStream)).use { it.readText() }
                }
                outDeferred.await() to errDeferred.await()
            }
            val code = proc.waitFor()
            CommandResult(code, stdout.trim(), stderr.trim())
        } catch (e: Exception) {
            CommandResult(-1, "", e.message ?: "su execution failed")
        }
    }

    private suspend fun execSuStreaming(
        command: String,
        onLine: (String) -> Unit,
    ): CommandResult = withContext(Dispatchers.IO) {
        try {
            val proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
            val all = StringBuilder()
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val text = line!!
                    all.appendLine(text)
                    onLine(text)
                }
            }
            val code = proc.waitFor()
            CommandResult(code, all.toString().trim(), "")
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
                kvmReady = root.optBoolean("kvm_ready", false),
                kgslReady = root.optBoolean("kgsl_ready", false),
                maliReady = root.optBoolean("mali_ready", false),
                drmReady = root.optBoolean("drm_ready", false),
                touchDev = root.optString("touch_dev", ""),
                crosvmStaged = root.optBoolean("crosvm_staged", false),
                ctlStaged = root.optBoolean("ctl_staged", false),
                crosvmVersion = root.optString("crosvm_version", "not-staged"),
                vmRunning = root.optBoolean("vm_running", false),
                activeInstance = root.optString("active_instance", ""),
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

    suspend fun fetchBaseImages(): List<BaseImageInfo> {
        val res = execSu("$stageDir/runtime.sh images list --json")
        if (res.exitCode != 0 || res.stdout.isBlank()) return emptyList()
        return try {
            val arr = JSONObject(res.stdout).optJSONArray("images") ?: return emptyList()
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        BaseImageInfo(
                            id = o.getString("id"),
                            name = o.optString("name", o.getString("id")),
                            oem = o.optString("oem", "generic"),
                            platform = o.optString("platform", "qcom-sm8750"),
                            model = o.optString("model", "Unknown"),
                            socSku = o.optString("soc_sku", ""),
                            hardwareSku = o.optString("hardware_sku", ""),
                            androidVersion = o.optInt("android_version", 17),
                            width = o.optInt("width", 1080),
                            height = o.optInt("height", 2340),
                            refreshHz = o.optInt("refresh_hz", 120),
                            baseLogicalBytes = o.optLong("base_logical_bytes", 0L),
                            baseDiskBytes = o.optLong("base_disk_bytes", 0L),
                            ready = o.optBoolean("ready", false),
                            instanceCount = o.optInt("instance_count", 0),
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun fetchInstances(): List<ContainerInstance> {
        val res = execSu("$stageDir/runtime.sh instances list --json")
        if (res.exitCode != 0 || res.stdout.isBlank()) return emptyList()
        return try {
            val arr = JSONObject(res.stdout).optJSONArray("instances") ?: return emptyList()
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        ContainerInstance(
                            id = o.getString("id"),
                            name = o.optString("name", o.getString("id")),
                            imageId = o.optString("image_id", ""),
                            imageName = o.optString("image_name", ""),
                            imageModel = o.optString("image_model", ""),
                            oem = o.optString("oem", "generic"),
                            platform = o.optString("platform", "qcom-sm8750"),
                            androidVersion = o.optInt("android_version", 17),
                            width = o.optInt("width", 1080),
                            height = o.optInt("height", 2340),
                            refreshHz = o.optInt("refresh_hz", 120),
                            storageGb = o.optInt("storage_gb", 64),
                            identitySeed = o.optLong("identity_seed", 1L),
                            serial = o.optString("serial", ""),
                            ufsSerial = o.optString("ufs_serial", ""),
                            wifiMac = o.optString("wifi_mac", ""),
                            btMac = o.optString("bt_mac", ""),
                            imei = o.optString("imei", ""),
                            imei2 = o.optString("imei2", ""),
                            androidId = o.optString("android_id", ""),
                            drmId = o.optString("drm_id", ""),
                            vcpus = o.optInt("vcpus", 8),
                            thermalProfile = o.optString("thermal_profile", "auto"),
                            strongboxMode = o.optString("strongbox_mode", "host-bridge"),
                            keyboxPath = o.optString("keybox_path", ""),
                            overlayDiskBytes = o.optLong("overlay_disk_bytes", 0L),
                            overlayLogicalBytes = o.optLong("overlay_logical_bytes", 0L),
                            ready = o.optBoolean("ready", false),
                            running = o.optBoolean("running", false),
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun importFirmwareImage(
        archivePath: String,
        displayName: String,
        oem: String,
        androidVersion: Int,
        onProgress: (Int, String) -> Unit,
    ): CommandResult {
        val cmd = buildString {
            append("$stageDir/runtime.sh images import")
            append(" --archive ").append(shellQuote(archivePath))
            if (displayName.isNotBlank()) {
                append(" --name ").append(shellQuote(displayName.trim()))
            }
            append(" --oem ").append(shellQuote(oem))
            append(" --android ").append(androidVersion)
        }
        return execSuStreaming(cmd) { line ->
            if (line.startsWith("PROGRESS ")) {
                val rest = line.removePrefix("PROGRESS ").trim()
                val sp = rest.indexOf(' ')
                if (sp > 0) {
                    val pct = rest.substring(0, sp).toIntOrNull() ?: 0
                    val msg = rest.substring(sp + 1).trim()
                    onProgress(pct.coerceIn(0, 100), msg)
                }
            }
        }
    }

    suspend fun deleteBaseImage(imageId: String): CommandResult =
        execSu("$stageDir/runtime.sh images delete --id ${shellQuote(imageId)}")

    suspend fun createContainer(
        imageId: String,
        name: String,
        storageGb: Int,
        vcpus: Int,
        thermal: ThermalProfile,
        strongboxMode: String,
        keyboxPath: String? = null,
    ): CommandResult {
        val cmd = buildString {
            append("$stageDir/runtime.sh instances create")
            append(" --image ").append(shellQuote(imageId))
            append(" --name ").append(shellQuote(name.trim()))
            append(" --storage-gb ").append(storageGb)
            append(" --vcpus ").append(vcpus)
            append(" --thermal ").append(thermal.cliValue)
            append(" --strongbox ").append(shellQuote(strongboxMode))
            if (!keyboxPath.isNullOrBlank()) {
                append(" --keybox ").append(shellQuote(keyboxPath.trim()))
            }
        }
        return execSu(cmd)
    }

    suspend fun resizeContainer(instanceId: String, newStorageGb: Int): CommandResult =
        execSu("$stageDir/runtime.sh instances resize --id ${shellQuote(instanceId)} --storage-gb $newStorageGb")

    suspend fun regenerateContainerIdentity(instanceId: String): CommandResult =
        execSu("$stageDir/runtime.sh instances regenerate-identity --id ${shellQuote(instanceId)}")

    suspend fun setContainerIdentity(
        instanceId: String,
        serial: String,
        wifiMac: String,
        btMac: String,
        imei: String,
        imei2: String,
        androidId: String,
        ufsSerial: String,
        drmId: String,
    ): CommandResult {
        val cmd = buildString {
            append("$stageDir/runtime.sh instances set-identity --id ").append(shellQuote(instanceId))
            if (serial.isNotBlank()) append(" --serial ").append(shellQuote(serial.trim()))
            if (wifiMac.isNotBlank()) append(" --wifi-mac ").append(shellQuote(wifiMac.trim()))
            if (btMac.isNotBlank()) append(" --bt-mac ").append(shellQuote(btMac.trim()))
            if (imei.isNotBlank()) append(" --imei ").append(shellQuote(imei.trim()))
            if (imei2.isNotBlank()) append(" --imei2 ").append(shellQuote(imei2.trim()))
            if (androidId.isNotBlank()) append(" --android-id ").append(shellQuote(androidId.trim()))
            if (ufsSerial.isNotBlank()) append(" --ufs-serial ").append(shellQuote(ufsSerial.trim()))
            if (drmId.isNotBlank()) append(" --drm-id ").append(shellQuote(drmId.trim()))
        }
        return execSu(cmd)
    }

    suspend fun setContainerAttestation(
        instanceId: String,
        strongboxMode: String,
        keyboxPath: String? = null,
        clearKeybox: Boolean = false,
    ): CommandResult {
        val cmd = buildString {
            append("$stageDir/runtime.sh instances set-attestation --id ").append(shellQuote(instanceId))
            append(" --strongbox ").append(shellQuote(strongboxMode))
            if (clearKeybox) {
                append(" --clear-keybox")
            } else if (!keyboxPath.isNullOrBlank()) {
                append(" --keybox ").append(shellQuote(keyboxPath.trim()))
            }
        }
        return execSu(cmd)
    }

    suspend fun probeHostStrongBox(): Pair<StrongBoxProbeReport?, String?> {
        val res = execSu("$stageDir/runtime.sh strongbox-probe --json")
        if (res.stdout.isBlank()) {
            return null to (res.stderr.ifBlank { "Host StrongBox probe unavailable." })
        }
        return try {
            val o = JSONObject(res.stdout)
            val sb = o.optJSONObject("strongbox") ?: JSONObject()
            val tee = o.optJSONObject("tee") ?: JSONObject()
            StrongBoxProbeReport(
                ok = o.optBoolean("ok", false),
                strongboxAvailable = sb.optBoolean("available", false),
                strongboxName = sb.optString("name", ""),
                strongboxAttestOk = sb.optBoolean("attest_ok", false),
                strongboxSignOk = sb.optBoolean("sign_ok", false),
                strongboxCerts = sb.optInt("cert_chain_len", 0),
                teeAvailable = tee.optBoolean("available", false),
                teeName = tee.optString("name", ""),
                teeAttestOk = tee.optBoolean("attest_ok", false),
                teeSignOk = tee.optBoolean("sign_ok", false),
                teeCerts = tee.optInt("cert_chain_len", 0),
            ) to null
        } catch (e: Exception) {
            null to (e.message ?: "StrongBox probe JSON parse error")
        }
    }

    suspend fun resetContainer(instanceId: String): CommandResult =
        execSu("$stageDir/runtime.sh instances reset --id ${shellQuote(instanceId)}")

    suspend fun deleteContainer(instanceId: String): CommandResult =
        execSu("$stageDir/runtime.sh instances delete --id ${shellQuote(instanceId)}")

    suspend fun runSmokeTest(): CommandResult = execSu("$stageDir/runtime.sh smoke-test")

    suspend fun fetchStealthAudit(): Pair<StealthAuditReport?, String?> {
        val res = execSu("$stageDir/runtime.sh stealth-audit --json")
        if (res.stdout.isBlank()) {
            return null to (res.stderr.ifBlank { "No stealth audit telemetry available yet." })
        }
        return try {
            val o = JSONObject(res.stdout)
            StealthAuditReport(
                overall = o.optString("overall", "unknown"),
                dtbClean = o.optString("dtb_clean", "unknown"),
                dtbForbiddenHits = o.optInt("dtb_forbidden_hits", 0),
                avbSuccess = o.optBoolean("avb_success", false),
                selinuxEnforcing = o.optBoolean("selinux_enforcing", false),
                verifiedBootGreen = o.optBoolean("verified_boot_green", false),
                nativeUfs = o.optBoolean("native_ufs", false),
                nativeTouch = o.optBoolean("native_touch", false),
                nativeGpuKgsl = o.optBoolean("native_gpu_kgsl", false),
                gpuExecErrors = o.optInt("gpu_exec_errors", 0),
                ubwcDrmCommits = o.optInt("ubwc_drm_commits", 0),
                dsiDmaTimeouts = o.optInt("dsi_dma_timeouts", 0),
            ) to null
        } catch (e: Exception) {
            null to (e.message ?: "Stealth audit JSON parse error")
        }
    }

    suspend fun loadGkiModules(): CommandResult = execSu("$stageDir/runtime.sh load-mods")

    suspend fun installKsuHugepageModule(): CommandResult = execSu("$stageDir/runtime.sh install-ksu-hugepage")

    suspend fun startInstance(
        instanceId: String,
        vcpus: Int,
        thermal: ThermalProfile,
        returnMode: ReturnMode,
    ): CommandResult = execSu(
        "mkdir -p ${shellQuote("$stageDir/logs")} && " +
            "setsid sh ${shellQuote("$stageDir/runtime.sh")} start" +
            " --instance ${shellQuote(instanceId)}" +
            " --cpus $vcpus" +
            " --thermal ${thermal.cliValue}" +
            " --mode full" +
            " --return-mode ${returnMode.cliValue}" +
            " </dev/null >${shellQuote("$stageDir/logs/app-launch.log")} 2>&1 &"
    )

    suspend fun stopVm(): CommandResult = execSu("$stageDir/runtime.sh stop")
}
