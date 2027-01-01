// SPDX-License-Identifier: GPL-3.0-only
package org.silicavm.app.ui

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeTopAppBar
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.silicavm.app.BuildConfig
import org.silicavm.app.R
import org.silicavm.app.model.BaseImageInfo
import org.silicavm.app.model.ContainerInstance
import org.silicavm.app.model.HostStatus
import org.silicavm.app.model.ReleaseUpdateInfo
import org.silicavm.app.model.ReturnMode
import org.silicavm.app.model.StealthAuditReport
import org.silicavm.app.model.StrongBoxProbeReport
import org.silicavm.app.model.ThermalProfile
import org.silicavm.app.model.UpdateUiState
import org.silicavm.app.runtime.RuntimeBridge
import org.silicavm.app.updater.GitHubUpdater
import java.io.File
import java.util.Locale

private const val PREFS_NAME = "silicavm_prefs"
private const val KEY_GITHUB_REPO = "github_repo"
private const val KEY_AUTO_CHECK = "auto_check_updates"

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val kib = 1024.0
    val mib = kib * 1024.0
    val gib = mib * 1024.0
    return when {
        bytes >= gib -> String.format(Locale.US, "%.2f GiB", bytes / gib)
        bytes >= mib -> String.format(Locale.US, "%.1f MiB", bytes / mib)
        bytes >= kib -> String.format(Locale.US, "%.0f KiB", bytes / kib)
        else -> "$bytes B"
    }
}

private fun queryDisplayName(context: Context, uri: Uri): String? {
    return try {
        context.contentResolver.query(
            uri,
            arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) cursor.getString(idx) else null
            } else null
        }
    } catch (_: Exception) {
        null
    }
}

private fun resolveDocumentUriToPath(context: Context, uri: Uri): String? {
    if (uri.scheme == "file") return uri.path
    return try {
        if (DocumentsContract.isDocumentUri(context, uri)) {
            val docId = DocumentsContract.getDocumentId(uri)
            when (uri.authority) {
                "com.android.externalstorage.documents" -> {
                    val split = docId.split(":")
                    if (split.size >= 2) {
                        val type = split[0]
                        val rel = split[1]
                        if (type.equals("primary", ignoreCase = true)) {
                            "/storage/emulated/0/$rel"
                        } else {
                            "/storage/$type/$rel"
                        }
                    } else null
                }
                "com.android.providers.downloads.documents" -> {
                    if (docId.startsWith("raw:")) {
                        docId.removePrefix("raw:")
                    } else {
                        // Android 10+ / One UI uses msf:<mediaStoreId> or numeric download IDs.
                        // Resolve via DISPLAY_NAME under /storage/emulated/0/Download(s) or MediaStore.
                        val displayName = queryDisplayName(context, uri)?.let { File(it).name }
                        if (!displayName.isNullOrBlank()) {
                            listOf(
                                "/storage/emulated/0/Download/$displayName",
                                "/storage/emulated/0/Downloads/$displayName",
                                "/storage/emulated/0/$displayName",
                            ).firstOrNull { File(it).exists() }
                                ?: "/storage/emulated/0/Download/$displayName"
                        } else null
                    }
                }
                else -> {
                    val displayName = queryDisplayName(context, uri)?.let { File(it).name }
                    if (!displayName.isNullOrBlank()) {
                        listOf(
                            "/storage/emulated/0/Download/$displayName",
                            "/storage/emulated/0/Downloads/$displayName",
                            "/storage/emulated/0/$displayName",
                        ).firstOrNull { File(it).exists() }
                    } else null
                }
            }
        } else {
            val displayName = queryDisplayName(context, uri)?.let { File(it).name }
            if (!displayName.isNullOrBlank()) {
                listOf(
                    "/storage/emulated/0/Download/$displayName",
                    "/storage/emulated/0/Downloads/$displayName",
                ).firstOrNull { File(it).exists() }
            } else null
        }
    } catch (_: Exception) {
        null
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val bridge = remember { RuntimeBridge() }
    val updater = remember { GitHubUpdater() }
    val prefs = remember { context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE) }

    var selectedTab by remember { mutableIntStateOf(0) }
    var hostStatus by remember { mutableStateOf(HostStatus()) }
    var hostError by remember { mutableStateOf<String?>(null) }
    var stealthAudit by remember { mutableStateOf<StealthAuditReport?>(null) }
    var strongBoxProbe by remember { mutableStateOf<StrongBoxProbeReport?>(null) }
    var baseImages by remember { mutableStateOf<List<BaseImageInfo>>(emptyList()) }
    var instances by remember { mutableStateOf<List<ContainerInstance>>(emptyList()) }
    var selectedInstanceId by remember { mutableStateOf("") }

    var vcpus by remember { mutableIntStateOf(8) }
    var thermal by remember { mutableStateOf(ThermalProfile.AUTO) }
    var returnMode by remember { mutableStateOf(ReturnMode.REBOOT) }
    var lastConsoleOutput by remember { mutableStateOf("") }
    var isBusy by remember { mutableStateOf(false) }

    // Container dialog states
    var showCreateDialog by remember { mutableStateOf(false) }
    var createPresetImageId by remember { mutableStateOf<String?>(null) }
    var createKeyboxPath by remember { mutableStateOf<String?>(null) }
    var createKeyboxName by remember { mutableStateOf<String?>(null) }
    var createError by remember { mutableStateOf<String?>(null) }
    var resizeTarget by remember { mutableStateOf<ContainerInstance?>(null) }
    var identityTargetId by remember { mutableStateOf<String?>(null) }
    var identityError by remember { mutableStateOf<String?>(null) }
    var attestationTargetId by remember { mutableStateOf<String?>(null) }
    var attestationError by remember { mutableStateOf<String?>(null) }
    var pendingKeyboxPath by remember { mutableStateOf<String?>(null) }
    var pendingKeyboxName by remember { mutableStateOf<String?>(null) }
    var resetTarget by remember { mutableStateOf<ContainerInstance?>(null) }
    var deleteContainerTarget by remember { mutableStateOf<ContainerInstance?>(null) }
    var deleteImageTarget by remember { mutableStateOf<BaseImageInfo?>(null) }

    // On-device firmware installer state
    var archivePathInput by remember { mutableStateOf("") }
    var imageNameInput by remember { mutableStateOf("") }
    var imageOemInput by remember { mutableStateOf("auto") }
    var installProgress by remember { mutableStateOf<Pair<Int, String>?>(null) }

    var githubRepo by remember {
        mutableStateOf(prefs.getString(KEY_GITHUB_REPO, BuildConfig.GITHUB_REPO) ?: BuildConfig.GITHUB_REPO)
    }
    var autoCheckUpdates by remember {
        mutableStateOf(prefs.getBoolean(KEY_AUTO_CHECK, true))
    }
    var updateState by remember { mutableStateOf<UpdateUiState>(UpdateUiState.Idle) }
    var bannerDismissed by remember { mutableStateOf(false) }

    val keyboxPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            try {
                val displayName = queryDisplayName(context, uri)?.let { File(it).name } ?: "keybox.xml"
                val tmp = File(context.cacheDir, "import-keybox-${System.currentTimeMillis()}.xml")
                context.contentResolver.openInputStream(uri)?.use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                if (tmp.length() > 0L) {
                    if (showCreateDialog) {
                        createKeyboxPath?.let { File(it).delete() }
                        createKeyboxPath = tmp.absolutePath
                        createKeyboxName = displayName
                        createError = null
                    } else {
                        pendingKeyboxPath?.let { File(it).delete() }
                        pendingKeyboxPath = tmp.absolutePath
                        pendingKeyboxName = displayName
                        attestationError = null
                    }
                } else {
                    tmp.delete()
                    val msg = "Selected keybox.xml file is empty."
                    if (showCreateDialog) createError = msg else attestationError = msg
                }
            } catch (e: Exception) {
                val msg = e.message ?: "Failed to read selected keybox.xml"
                if (showCreateDialog) createError = msg else attestationError = msg
            }
        }
    }

    val firmwarePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            val resolved = resolveDocumentUriToPath(context, uri)
            if (resolved != null) {
                archivePathInput = resolved
                if (imageNameInput.isBlank()) {
                    imageNameInput = resolved.substringAfterLast('/').substringBeforeLast('.')
                }
            } else {
                lastConsoleOutput = "Selected URI ($uri) could not be mapped to a direct filesystem path; enter /storage/emulated/0/... manually."
            }
        }
    }

    fun refreshAll() {
        scope.launch {
            isBusy = true
            val (status, err) = bridge.fetchHostStatus()
            hostStatus = status
            hostError = err
            if (status.rootActive) {
                val (audit, _) = bridge.fetchStealthAudit()
                stealthAudit = audit
            }
            baseImages = bridge.fetchBaseImages()
            instances = bridge.fetchInstances()
            if (instances.none { it.id == selectedInstanceId } && instances.isNotEmpty()) {
                selectedInstanceId = instances.first().id
            }
            isBusy = false
        }
    }

    fun checkUpdates(silentIfUpToDate: Boolean) {
        scope.launch {
            updateState = UpdateUiState.Checking
            val result = updater.checkLatestRelease(githubRepo, BuildConfig.VERSION_NAME)
            result.onSuccess { info ->
                if (info != null) {
                    bannerDismissed = false
                    updateState = UpdateUiState.Available(info)
                } else {
                    updateState = if (silentIfUpToDate) {
                        UpdateUiState.Idle
                    } else {
                        UpdateUiState.UpToDate(BuildConfig.VERSION_NAME)
                    }
                }
            }.onFailure { err ->
                updateState = if (silentIfUpToDate) {
                    UpdateUiState.Idle
                } else {
                    UpdateUiState.Error(err.message ?: "Network error")
                }
            }
        }
    }

    fun performUpdate(info: ReleaseUpdateInfo) {
        if (info.apkDownloadUrl == null) {
            updateState = UpdateUiState.Error(
                context.getString(R.string.update_no_apk_asset, info.tagName)
            )
            return
        }
        scope.launch {
            updateState = UpdateUiState.Downloading(info, 0)
            val res = updater.downloadAndVerifyApk(
                context = context,
                info = info,
                onProgress = { pct -> updateState = UpdateUiState.Downloading(info, pct) },
                onVerifying = { updateState = UpdateUiState.Verifying(info) },
            )
            res.onSuccess { apkFile ->
                updateState = UpdateUiState.ReadyToInstall(info)
                updater.launchInstaller(context, apkFile)
            }.onFailure { err ->
                val msg = if (err is SecurityException) {
                    context.getString(R.string.update_sha_mismatch)
                } else {
                    err.message ?: "Download failed"
                }
                updateState = UpdateUiState.Error(msg)
            }
        }
    }

    LaunchedEffect(Unit) {
        refreshAll()
        if (autoCheckUpdates) {
            checkUpdates(silentIfUpToDate = true)
        }
    }

    val scrollBehavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        topBar = {
            LargeTopAppBar(
                title = {
                    Column {
                        Text(
                            text = when (selectedTab) {
                                0 -> stringResource(R.string.containers_header_title)
                                1 -> stringResource(R.string.images_header_title)
                                2 -> stringResource(R.string.host_header_title)
                                else -> stringResource(R.string.settings_header_title)
                            }
                        )
                        Text(
                            text = stringResource(R.string.app_subtitle),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { refreshAll() }, enabled = !isBusy) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = stringResource(R.string.action_refresh),
                        )
                    }
                },
                scrollBehavior = scrollBehavior,
            )
        },
        floatingActionButton = {
            if (selectedTab == 0 && hostStatus.rootActive && hostStatus.ctlStaged) {
                ExtendedFloatingActionButton(
                    onClick = {
                        createPresetImageId = null
                        createError = null
                        showCreateDialog = true
                    },
                    icon = { Icon(Icons.Rounded.Add, contentDescription = null) },
                    text = { Text(stringResource(R.string.action_new_container)) },
                    shape = RoundedCornerShape(20.dp),
                )
            }
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Smartphone, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_containers)) },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Rounded.Layers, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_images)) },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Rounded.Memory, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_host)) },
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_settings)) },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (isBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            UpdateBanner(
                state = updateState,
                dismissed = bannerDismissed,
                onDismiss = { bannerDismissed = true },
                onInstall = { performUpdate(it) },
            )

            when (selectedTab) {
                0 -> ContainersTab(
                    instances = instances,
                    selectedInstanceId = selectedInstanceId,
                    hostStatus = hostStatus,
                    vcpus = vcpus,
                    thermal = thermal,
                    returnMode = returnMode,
                    onSelectInstance = { selectedInstanceId = it },
                    onVcpusChange = { vcpus = it },
                    onThermalChange = { thermal = it },
                    onReturnModeChange = { returnMode = it },
                    onResizeClick = { resizeTarget = it },
                    onIdentityClick = {
                        identityError = null
                        identityTargetId = it.id
                    },
                    onAttestationClick = {
                        attestationError = null
                        pendingKeyboxPath = null
                        pendingKeyboxName = null
                        attestationTargetId = it.id
                    },
                    onResetClick = { resetTarget = it },
                    onDeleteClick = { deleteContainerTarget = it },
                    onLaunchInstance = { targetId ->
                        selectedInstanceId = targetId
                        scope.launch {
                            isBusy = true
                            val res = if (hostStatus.vmRunning) {
                                bridge.stopVm()
                            } else {
                                bridge.startInstance(targetId, vcpus, thermal, returnMode)
                            }
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            refreshAll()
                        }
                    },
                    onSmokeTest = {
                        scope.launch {
                            isBusy = true
                            val res = bridge.runSmokeTest()
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            selectedTab = 3
                            isBusy = false
                        }
                    },
                    onLaunchOrStop = {
                        scope.launch {
                            isBusy = true
                            val res = if (hostStatus.vmRunning) {
                                bridge.stopVm()
                            } else {
                                bridge.startInstance(selectedInstanceId, vcpus, thermal, returnMode)
                            }
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            refreshAll()
                        }
                    },
                )
                1 -> ImagesTab(
                    images = baseImages,
                    hostStatus = hostStatus,
                    archivePath = archivePathInput,
                    displayName = imageNameInput,
                    oem = imageOemInput,
                    installProgress = installProgress,
                    onArchivePathChange = { archivePathInput = it },
                    onDisplayNameChange = { imageNameInput = it },
                    onOemChange = { imageOemInput = it },
                    onPickArchive = { firmwarePicker.launch(arrayOf("*/*")) },
                    onInstallArchive = {
                        scope.launch {
                            isBusy = true
                            installProgress = 1 to "Starting native ARM64 unpacker..."
                            val res = bridge.importFirmwareImage(
                                archivePath = archivePathInput.trim(),
                                displayName = imageNameInput.trim(),
                                oem = imageOemInput,
                                androidVersion = 17,
                                onProgress = { pct, msg -> installProgress = pct to msg },
                            )
                            installProgress = null
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            if (res.exitCode == 0) {
                                val prevIds = baseImages.map { it.id }.toSet()
                                archivePathInput = ""
                                imageNameInput = ""
                                val updatedImages = bridge.fetchBaseImages()
                                baseImages = updatedImages
                                val newlyAdded = updatedImages.firstOrNull { it.id !in prevIds }
                                    ?: updatedImages.lastOrNull()
                                if (newlyAdded != null) {
                                    createPresetImageId = newlyAdded.id
                                    createError = null
                                    showCreateDialog = true
                                }
                            }
                            refreshAll()
                        }
                    },
                    onCreateContainerFromImage = { img ->
                        createPresetImageId = img.id
                        createError = null
                        showCreateDialog = true
                    },
                    onDeleteImage = { deleteImageTarget = it },
                )
                2 -> HostTab(
                    hostStatus = hostStatus,
                    hostError = hostError,
                    stealthAudit = stealthAudit,
                    strongBoxProbe = strongBoxProbe,
                    onRunStrongBoxProbe = {
                        scope.launch {
                            isBusy = true
                            val (report, err) = bridge.probeHostStrongBox()
                            strongBoxProbe = report
                            lastConsoleOutput = if (report != null) {
                                "Host StrongBox probe: ok=${report.ok}, StrongBox=${report.strongboxName} (${report.strongboxCerts} certs), TEE=${report.teeName} (${report.teeCerts} certs)"
                            } else {
                                err ?: "Host StrongBox probe failed"
                            }
                            isBusy = false
                        }
                    },
                    onRunStealthAudit = {
                        scope.launch {
                            isBusy = true
                            val (audit, err) = bridge.fetchStealthAudit()
                            stealthAudit = audit
                            lastConsoleOutput = if (audit != null) {
                                "Stealth audit: overall=${audit.overall}, dtb=${audit.dtbClean} (${audit.dtbForbiddenHits} hits), " +
                                    "UBWC commits=${audit.ubwcDrmCommits}, GPU EXEC ERR=${audit.gpuExecErrors}, DSI timeouts=${audit.dsiDmaTimeouts}"
                            } else {
                                err ?: "Stealth audit unavailable"
                            }
                            isBusy = false
                        }
                    },
                    onLoadModules = {
                        scope.launch {
                            isBusy = true
                            val res = bridge.loadGkiModules()
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            refreshAll()
                        }
                    },
                    onInstallKsuHugepage = {
                        scope.launch {
                            isBusy = true
                            val res = bridge.installKsuHugepageModule()
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            refreshAll()
                        }
                    },
                )
                else -> SettingsTab(
                    githubRepo = githubRepo,
                    autoCheckUpdates = autoCheckUpdates,
                    updateState = updateState,
                    lastConsoleOutput = lastConsoleOutput,
                    onRepoChange = { githubRepo = it },
                    onSaveRepo = {
                        prefs.edit().putString(KEY_GITHUB_REPO, githubRepo.trim()).apply()
                    },
                    onAutoCheckChange = { enabled ->
                        autoCheckUpdates = enabled
                        prefs.edit().putBoolean(KEY_AUTO_CHECK, enabled).apply()
                    },
                    onCheckUpdates = { checkUpdates(silentIfUpToDate = false) },
                    onPerformUpdate = { performUpdate(it) },
                )
            }
        }
    }

    // Create Container Dialog
    if (showCreateDialog) {
        CreateContainerDialog(
            images = baseImages,
            presetImageId = createPresetImageId,
            pendingKeyboxName = createKeyboxName,
            errorMessage = createError,
            busy = isBusy,
            onPickKeybox = { keyboxPicker.launch(arrayOf("text/xml", "application/xml", "*/*")) },
            onClearKeybox = {
                createKeyboxPath?.let { File(it).delete() }
                createKeyboxPath = null
                createKeyboxName = null
            },
            onDismiss = {
                createKeyboxPath?.let { File(it).delete() }
                createKeyboxPath = null
                createKeyboxName = null
                createError = null
                showCreateDialog = false
            },
            onCreate = { imageId, name, storageGb, strongbox ->
                scope.launch {
                    isBusy = true
                    createError = null
                    val kbPath = if (strongbox == "emu-keybox") createKeyboxPath else null
                    val prevInstIds = instances.map { it.id }.toSet()
                    val res = try {
                        bridge.createContainer(
                            imageId = imageId,
                            name = name,
                            storageGb = storageGb,
                            vcpus = vcpus,
                            thermal = thermal,
                            strongboxMode = strongbox,
                            keyboxPath = kbPath,
                        )
                    } finally {
                        createKeyboxPath?.let { File(it).delete() }
                        createKeyboxPath = null
                        createKeyboxName = null
                    }
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    if (res.exitCode == 0) {
                        showCreateDialog = false
                        val updatedInsts = bridge.fetchInstances()
                        instances = updatedInsts
                        updatedInsts.firstOrNull { it.id !in prevInstIds }?.let {
                            selectedInstanceId = it.id
                        }
                        selectedTab = 0
                    } else {
                        createError = res.stderr.ifBlank { res.stdout }
                    }
                    refreshAll()
                }
            },
        )
    }

    // Container Identity Dialog (view, 1-tap regenerate, or customize hardware IDs)
    val identityTarget = instances.find { it.id == identityTargetId }
    if (identityTarget != null) {
        ContainerIdentityDialog(
            instance = identityTarget,
            errorMessage = identityError,
            busy = isBusy,
            onDismiss = {
                identityTargetId = null
                identityError = null
            },
            onRegenerateAll = {
                scope.launch {
                    isBusy = true
                    identityError = null
                    val res = bridge.regenerateContainerIdentity(identityTarget.id)
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    if (res.exitCode != 0) {
                        identityError = res.stderr.ifBlank { res.stdout }
                    }
                    refreshAll()
                }
            },
            onSave = { serial, wifiMac, btMac, imei, imei2, androidId, ufsSerial, drmId ->
                scope.launch {
                    isBusy = true
                    identityError = null
                    val res = bridge.setContainerIdentity(
                        instanceId = identityTarget.id,
                        serial = serial,
                        wifiMac = wifiMac,
                        btMac = btMac,
                        imei = imei,
                        imei2 = imei2,
                        androidId = androidId,
                        ufsSerial = ufsSerial,
                        drmId = drmId,
                    )
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    if (res.exitCode == 0) {
                        identityTargetId = null
                    } else {
                        identityError = res.stderr.ifBlank { res.stdout }
                    }
                    refreshAll()
                }
            },
        )
    }

    // Container Attestation / Play Integrity Dialog (Host StrongBox, Local Keybox, or Synthetic)
    val attestationTarget = instances.find { it.id == attestationTargetId }
    if (attestationTarget != null) {
        ContainerAttestationDialog(
            instance = attestationTarget,
            pendingKeyboxPath = pendingKeyboxPath,
            pendingKeyboxName = pendingKeyboxName,
            probeReport = strongBoxProbe,
            errorMessage = attestationError,
            busy = isBusy,
            onDismiss = {
                pendingKeyboxPath?.let { File(it).delete() }
                pendingKeyboxPath = null
                attestationTargetId = null
                attestationError = null
            },
            onPickKeybox = { keyboxPicker.launch(arrayOf("text/xml", "application/xml", "*/*")) },
            onProbeStrongBox = {
                scope.launch {
                    isBusy = true
                    attestationError = null
                    val (report, err) = bridge.probeHostStrongBox()
                    strongBoxProbe = report
                    if (err != null) {
                        attestationError = err
                    }
                    isBusy = false
                }
            },
            onClearKeybox = { mode ->
                scope.launch {
                    isBusy = true
                    attestationError = null
                    pendingKeyboxPath?.let { File(it).delete() }
                    pendingKeyboxPath = null
                    val res = bridge.setContainerAttestation(
                        instanceId = attestationTarget.id,
                        strongboxMode = mode,
                        clearKeybox = true,
                    )
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    if (res.exitCode != 0) {
                        attestationError = res.stderr.ifBlank { res.stdout }
                    }
                    refreshAll()
                }
            },
            onSave = { mode ->
                scope.launch {
                    isBusy = true
                    attestationError = null
                    val kbPath = pendingKeyboxPath
                    val res = try {
                        bridge.setContainerAttestation(
                            instanceId = attestationTarget.id,
                            strongboxMode = mode,
                            keyboxPath = if (mode == "emu-keybox") kbPath else null,
                        )
                    } finally {
                        kbPath?.let { File(it).delete() }
                        pendingKeyboxPath = null
                    }
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    if (res.exitCode == 0) {
                        attestationTargetId = null
                    } else {
                        attestationError = res.stderr.ifBlank { res.stdout }
                    }
                    refreshAll()
                }
            },
        )
    }

    // Resize Container Dialog
    resizeTarget?.let { target ->
        ResizeContainerDialog(
            instance = target,
            onDismiss = { resizeTarget = null },
            onConfirm = { newGb ->
                resizeTarget = null
                scope.launch {
                    isBusy = true
                    val res = bridge.resizeContainer(target.id, newGb)
                    lastConsoleOutput = listOf(res.stdout, res.stderr)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                    refreshAll()
                }
            },
        )
    }

    // Factory Reset Confirmation Dialog
    resetTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { resetTarget = null },
            title = { Text(stringResource(R.string.container_reset_title)) },
            text = { Text(stringResource(R.string.container_reset_body, target.name, target.serial)) },
            confirmButton = {
                Button(onClick = {
                    resetTarget = null
                    scope.launch {
                        isBusy = true
                        val res = bridge.resetContainer(target.id)
                        lastConsoleOutput = listOf(res.stdout, res.stderr)
                            .filter { it.isNotBlank() }
                            .joinToString("\n")
                        refreshAll()
                    }
                }) {
                    Text(stringResource(R.string.action_reset))
                }
            },
            dismissButton = {
                TextButton(onClick = { resetTarget = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    // Delete Container Confirmation Dialog
    deleteContainerTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteContainerTarget = null },
            title = { Text(stringResource(R.string.container_delete_title)) },
            text = { Text(stringResource(R.string.container_delete_body, target.name)) },
            confirmButton = {
                Button(onClick = {
                    deleteContainerTarget = null
                    scope.launch {
                        isBusy = true
                        val res = bridge.deleteContainer(target.id)
                        lastConsoleOutput = listOf(res.stdout, res.stderr)
                            .filter { it.isNotBlank() }
                            .joinToString("\n")
                        refreshAll()
                    }
                }) {
                    Text(stringResource(R.string.action_delete))
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteContainerTarget = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    // Delete Base Image Confirmation Dialog
    deleteImageTarget?.let { img ->
        AlertDialog(
            onDismissRequest = { deleteImageTarget = null },
            title = { Text(stringResource(R.string.image_delete_title)) },
            text = {
                Text(
                    if (img.instanceCount > 0) stringResource(R.string.image_delete_blocked)
                    else stringResource(R.string.image_delete_body, img.name, formatBytes(img.baseDiskBytes))
                )
            },
            confirmButton = {
                if (img.instanceCount == 0) {
                    Button(onClick = {
                        deleteImageTarget = null
                        scope.launch {
                            isBusy = true
                            val res = bridge.deleteBaseImage(img.id)
                            lastConsoleOutput = listOf(res.stdout, res.stderr)
                                .filter { it.isNotBlank() }
                                .joinToString("\n")
                            refreshAll()
                        }
                    }) {
                        Text(stringResource(R.string.action_delete))
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteImageTarget = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CreateContainerDialog(
    images: List<BaseImageInfo>,
    presetImageId: String?,
    pendingKeyboxName: String?,
    errorMessage: String?,
    busy: Boolean,
    onPickKeybox: () -> Unit,
    onClearKeybox: () -> Unit,
    onDismiss: () -> Unit,
    onCreate: (imageId: String, name: String, storageGb: Int, strongbox: String) -> Unit,
) {
    val initialImage = images.find { it.id == presetImageId } ?: images.firstOrNull()
    var chosenImageId by remember(images, presetImageId) { mutableStateOf(initialImage?.id ?: "") }
    var name by remember(presetImageId) {
        mutableStateOf(
            initialImage?.let { img ->
                if (img.model.isNotBlank() && img.model != "Unknown") "${img.oem.replaceFirstChar { it.uppercase() }} ${img.model}" else ""
            } ?: ""
        )
    }
    var storageGb by remember { mutableIntStateOf(64) }
    var strongbox by remember { mutableStateOf("emu-keybox") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.container_dialog_new_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (images.isEmpty()) {
                    Text(
                        text = stringResource(R.string.container_no_images_hint),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                } else {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.container_name_label)) },
                        placeholder = { Text(stringResource(R.string.container_name_placeholder)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Text(
                        text = stringResource(R.string.container_base_image_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        images.forEach { img ->
                            FilterChip(
                                selected = chosenImageId == img.id,
                                onClick = { chosenImageId = img.id },
                                label = { Text(img.name) },
                            )
                        }
                    }

                    Text(
                        text = stringResource(R.string.container_storage_size_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(32, 64, 128, 256).forEach { gb ->
                            FilterChip(
                                selected = storageGb == gb,
                                onClick = { storageGb = gb },
                                label = { Text("${gb}G") },
                            )
                        }
                    }

                    Text(
                        text = stringResource(R.string.container_strongbox_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(
                            "emu-keybox" to R.string.attestation_mode_emu_keybox,
                            "host-bridge" to R.string.attestation_mode_host_bridge,
                            "synthetic" to R.string.attestation_mode_synthetic,
                        ).forEach { (sb, labelRes) ->
                            FilterChip(
                                selected = strongbox == sb,
                                onClick = { strongbox = sb },
                                label = { Text(stringResource(labelRes)) },
                            )
                        }
                    }

                    val descRes = when (strongbox) {
                        "host-bridge" -> R.string.attestation_desc_host_bridge
                        "emu-keybox" -> R.string.attestation_desc_emu_keybox
                        else -> R.string.attestation_desc_synthetic
                    }
                    Text(
                        text = stringResource(descRes),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    if (strongbox == "emu-keybox") {
                        Text(
                            text = if (!pendingKeyboxName.isNullOrBlank()) {
                                "Selected: $pendingKeyboxName"
                            } else {
                                stringResource(R.string.attestation_keybox_status_none)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (!pendingKeyboxName.isNullOrBlank()) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilledTonalButton(
                                onClick = onPickKeybox,
                                enabled = !busy,
                                shape = RoundedCornerShape(16.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(stringResource(R.string.action_pick_keybox))
                            }
                            if (!pendingKeyboxName.isNullOrBlank()) {
                                OutlinedButton(
                                    onClick = onClearKeybox,
                                    enabled = !busy,
                                    shape = RoundedCornerShape(16.dp),
                                ) {
                                    Text(stringResource(R.string.action_clear_keybox))
                                }
                            }
                        }
                    }

                    if (!errorMessage.isNullOrBlank()) {
                        Text(
                            text = errorMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(chosenImageId, name.ifBlank { "Container" }, storageGb, strongbox) },
                enabled = !busy && images.isNotEmpty() && chosenImageId.isNotBlank(),
            ) {
                Text(stringResource(R.string.action_create))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ContainerAttestationDialog(
    instance: ContainerInstance,
    pendingKeyboxPath: String?,
    pendingKeyboxName: String?,
    probeReport: StrongBoxProbeReport?,
    errorMessage: String?,
    busy: Boolean,
    onDismiss: () -> Unit,
    onPickKeybox: () -> Unit,
    onProbeStrongBox: () -> Unit,
    onClearKeybox: (String) -> Unit,
    onSave: (String) -> Unit,
) {
    var mode by remember(instance) {
        mutableStateOf(
            when (instance.strongboxMode) {
                "host-bridge", "emu-keybox", "synthetic" -> instance.strongboxMode
                else -> "host-bridge"
            }
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.container_attestation_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = stringResource(R.string.container_attestation_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        "host-bridge" to R.string.attestation_mode_host_bridge,
                        "emu-keybox" to R.string.attestation_mode_emu_keybox,
                        "synthetic" to R.string.attestation_mode_synthetic,
                    ).forEach { (key, labelRes) ->
                        FilterChip(
                            selected = mode == key,
                            onClick = { mode = key },
                            label = { Text(stringResource(labelRes)) },
                        )
                    }
                }

                val descRes = when (mode) {
                    "host-bridge" -> R.string.attestation_desc_host_bridge
                    "emu-keybox" -> R.string.attestation_desc_emu_keybox
                    else -> R.string.attestation_desc_synthetic
                }
                Text(
                    text = stringResource(descRes),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (mode == "host-bridge") {
                    FilledTonalButton(
                        onClick = onProbeStrongBox,
                        enabled = !busy,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.action_probe_strongbox))
                    }
                    if (probeReport != null) {
                        Text(
                            text = buildString {
                                append(if (probeReport.ok) "PASS • " else "FAIL • ")
                                if (probeReport.strongboxAvailable) {
                                    append("StrongBox: ${probeReport.strongboxName} (${probeReport.strongboxCerts} certs)")
                                }
                                if (probeReport.teeAvailable) {
                                    if (probeReport.strongboxAvailable) append("\n")
                                    append("TEE: ${probeReport.teeName} (${probeReport.teeCerts} certs)")
                                }
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (probeReport.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        )
                    }
                } else if (mode == "emu-keybox") {
                    val hasKb = !pendingKeyboxPath.isNullOrBlank() || instance.keyboxPath.isNotBlank()
                    Text(
                        text = if (!pendingKeyboxPath.isNullOrBlank()) {
                            "Selected: ${pendingKeyboxName ?: "keybox.xml"} (tap Save to install)"
                        } else if (instance.keyboxPath.isNotBlank()) {
                            stringResource(R.string.attestation_keybox_status_set)
                        } else {
                            stringResource(R.string.attestation_keybox_status_none)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (hasKb) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilledTonalButton(
                            onClick = onPickKeybox,
                            enabled = !busy && !instance.running,
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_pick_keybox))
                        }
                        if (instance.keyboxPath.isNotBlank()) {
                            OutlinedButton(
                                onClick = { onClearKeybox(mode) },
                                enabled = !busy && !instance.running,
                                shape = RoundedCornerShape(16.dp),
                            ) {
                                Text(stringResource(R.string.action_clear_keybox))
                            }
                        }
                    }
                }

                if (!errorMessage.isNullOrBlank()) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(mode) },
                enabled = !busy && !instance.running,
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun ContainerIdentityDialog(
    instance: ContainerInstance,
    errorMessage: String?,
    busy: Boolean,
    onDismiss: () -> Unit,
    onRegenerateAll: () -> Unit,
    onSave: (
        serial: String,
        wifiMac: String,
        btMac: String,
        imei: String,
        imei2: String,
        androidId: String,
        ufsSerial: String,
        drmId: String,
    ) -> Unit,
) {
    var serial by remember(instance) { mutableStateOf(instance.serial) }
    var wifiMac by remember(instance) { mutableStateOf(instance.wifiMac) }
    var btMac by remember(instance) { mutableStateOf(instance.btMac) }
    var imei by remember(instance) { mutableStateOf(instance.imei) }
    var imei2 by remember(instance) { mutableStateOf(instance.imei2) }
    var androidId by remember(instance) { mutableStateOf(instance.androidId) }
    var ufsSerial by remember(instance) { mutableStateOf(instance.ufsSerial) }
    var drmId by remember(instance) { mutableStateOf(instance.drmId) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.container_identity_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.container_identity_body, instance.identitySeed),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FilledTonalButton(
                    onClick = onRegenerateAll,
                    enabled = !busy && !instance.running,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_regenerate_all))
                }
                if (!errorMessage.isNullOrBlank()) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                OutlinedTextField(
                    value = serial,
                    onValueChange = { serial = it },
                    label = { Text(stringResource(R.string.identity_field_serial)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = wifiMac,
                    onValueChange = { wifiMac = it },
                    label = { Text(stringResource(R.string.identity_field_wifi_mac)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = btMac,
                    onValueChange = { btMac = it },
                    label = { Text(stringResource(R.string.identity_field_bt_mac)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = imei,
                    onValueChange = { imei = it },
                    label = { Text(stringResource(R.string.identity_field_imei)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = imei2,
                    onValueChange = { imei2 = it },
                    label = { Text(stringResource(R.string.identity_field_imei2)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = androidId,
                    onValueChange = { androidId = it },
                    label = { Text(stringResource(R.string.identity_field_android_id)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = ufsSerial,
                    onValueChange = { ufsSerial = it },
                    label = { Text(stringResource(R.string.identity_field_ufs_serial)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = drmId,
                    onValueChange = { drmId = it },
                    label = { Text(stringResource(R.string.identity_field_drm_id)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(serial, wifiMac, btMac, imei, imei2, androidId, ufsSerial, drmId) },
                enabled = !busy && !instance.running && serial.isNotBlank(),
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun ResizeContainerDialog(
    instance: ContainerInstance,
    onDismiss: () -> Unit,
    onConfirm: (Int) -> Unit,
) {
    val options = listOf(64, 96, 128, 192, 256, 512).filter { it > instance.storageGb }
    var chosen by remember(instance) { mutableIntStateOf(options.firstOrNull() ?: (instance.storageGb + 32)) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.container_resize_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = stringResource(R.string.container_resize_body, instance.storageGb),
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    options.take(4).forEach { gb ->
                        FilterChip(
                            selected = chosen == gb,
                            onClick = { chosen = gb },
                            label = { Text("${gb}G") },
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(chosen) }, enabled = chosen > instance.storageGb) {
                Text(stringResource(R.string.action_resize))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun UpdateBanner(
    state: UpdateUiState,
    dismissed: Boolean,
    onDismiss: () -> Unit,
    onInstall: (ReleaseUpdateInfo) -> Unit,
) {
    val visible = !dismissed && (
        state is UpdateUiState.Available ||
            state is UpdateUiState.Downloading ||
            state is UpdateUiState.Verifying ||
            state is UpdateUiState.ReadyToInstall
        )
    AnimatedVisibility(visible = visible) {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            ),
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                when (state) {
                    is UpdateUiState.Available -> {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.SystemUpdate, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = stringResource(R.string.update_available_title, state.info.tagName),
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.update_available_body, BuildConfig.VERSION_NAME),
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { onInstall(state.info) }) {
                                Text(stringResource(R.string.action_update_now))
                            }
                            TextButton(onClick = onDismiss) {
                                Text(stringResource(R.string.action_dismiss))
                            }
                        }
                    }
                    is UpdateUiState.Downloading -> {
                        Text(
                            text = stringResource(R.string.update_downloading, state.percent),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { state.percent / 100f },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    is UpdateUiState.Verifying -> {
                        Text(
                            text = stringResource(R.string.update_verifying_sha),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                    is UpdateUiState.ReadyToInstall -> {
                        Text(
                            text = stringResource(R.string.update_ready_install),
                            style = MaterialTheme.typography.titleSmall,
                        )
                    }
                    else -> {}
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ContainersTab(
    instances: List<ContainerInstance>,
    selectedInstanceId: String,
    hostStatus: HostStatus,
    vcpus: Int,
    thermal: ThermalProfile,
    returnMode: ReturnMode,
    onSelectInstance: (String) -> Unit,
    onVcpusChange: (Int) -> Unit,
    onThermalChange: (ThermalProfile) -> Unit,
    onReturnModeChange: (ReturnMode) -> Unit,
    onResizeClick: (ContainerInstance) -> Unit,
    onIdentityClick: (ContainerInstance) -> Unit,
    onAttestationClick: (ContainerInstance) -> Unit,
    onResetClick: (ContainerInstance) -> Unit,
    onDeleteClick: (ContainerInstance) -> Unit,
    onLaunchInstance: (String) -> Unit,
    onSmokeTest: () -> Unit,
    onLaunchOrStop: () -> Unit,
) {
    LazyColumn(
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text(
                text = stringResource(R.string.containers_header_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (instances.isEmpty()) {
            item {
                Card(
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainer,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        Text(
                            text = stringResource(R.string.containers_empty_title),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.containers_empty_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        items(instances, key = { it.id }) { inst ->
            val selected = inst.id == selectedInstanceId
            Card(
                onClick = { onSelectInstance(inst.id) },
                shape = RoundedCornerShape(28.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (selected) {
                        MaterialTheme.colorScheme.secondaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainer
                    }
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = inst.name,
                                style = MaterialTheme.typography.titleLarge,
                            )
                            Text(
                                text = stringResource(
                                    R.string.container_detail_line,
                                    inst.imageName,
                                    inst.androidVersion,
                                    inst.width,
                                    inst.height,
                                    inst.refreshHz,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (selected) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(
                            R.string.container_storage_line,
                            formatBytes(inst.overlayDiskBytes),
                            inst.storageGb,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )

                    Spacer(Modifier.height(8.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        AssistChip(
                            onClick = { if (!inst.running) onIdentityClick(inst) },
                            label = { Text(stringResource(R.string.container_serial_chip, inst.serial)) },
                        )
                        if (inst.wifiMac.isNotBlank()) {
                            AssistChip(
                                onClick = { if (!inst.running) onIdentityClick(inst) },
                                label = { Text("MAC: ${inst.wifiMac}") },
                            )
                        }
                        AssistChip(
                            onClick = {},
                            label = { Text(stringResource(R.string.container_oem_chip, inst.oem.uppercase())) },
                        )
                        AssistChip(
                            onClick = { if (!inst.running) onAttestationClick(inst) },
                            label = { Text(stringResource(R.string.container_strongbox_chip, inst.strongboxMode)) },
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { onAttestationClick(inst) },
                            enabled = !inst.running,
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_attestation))
                        }
                        OutlinedButton(
                            onClick = { onIdentityClick(inst) },
                            enabled = !inst.running,
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Rounded.Badge, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_identity))
                        }
                        OutlinedButton(
                            onClick = { onResizeClick(inst) },
                            enabled = !inst.running,
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Rounded.Storage, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_resize))
                        }
                        OutlinedButton(
                            onClick = { onResetClick(inst) },
                            enabled = !inst.running,
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Icon(Icons.Rounded.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_reset))
                        }
                        IconButton(
                            onClick = { onDeleteClick(inst) },
                            enabled = !inst.running,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Delete,
                                contentDescription = stringResource(R.string.action_delete),
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = { onLaunchInstance(inst.id) },
                        enabled = hostStatus.rootActive && hostStatus.crosvmStaged && (!hostStatus.vmRunning || inst.running),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                    ) {
                        Icon(
                            imageVector = if (inst.running) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (inst.running) {
                                stringResource(R.string.action_stop_vm)
                            } else {
                                stringResource(R.string.action_launch_container, inst.name)
                            }
                        )
                    }
                }
            }
        }

        item {
            Card(
                shape = RoundedCornerShape(28.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Text(
                        text = stringResource(R.string.guest_launch_config_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Spacer(Modifier.height(10.dp))

                    // Auto-Max Gunyah RAM policy (no manual slider: always harvests max contiguous RAM)
                    Card(
                        shape = RoundedCornerShape(18.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Text(
                                text = stringResource(
                                    R.string.guest_ram_auto_title,
                                    hostStatus.memory.maxGuestMb,
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = stringResource(
                                    R.string.guest_ram_auto_body,
                                    hostStatus.memory.hostReserveMb,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    if (hostStatus.rootActive && !hostStatus.ksuHugepageInstalled) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = stringResource(R.string.guest_ksu_missing_warning),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = stringResource(R.string.guest_vcpus_label, vcpus),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(4, 6, 8).forEach { count ->
                            FilterChip(
                                selected = vcpus == count,
                                onClick = { onVcpusChange(count) },
                                label = { Text("$count") },
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.guest_thermal_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ThermalProfile.entries.forEach { t ->
                            val labelRes = when (t) {
                                ThermalProfile.AUTO -> R.string.thermal_auto
                                ThermalProfile.COOL -> R.string.thermal_cool
                                ThermalProfile.MAX -> R.string.thermal_max
                            }
                            FilterChip(
                                selected = thermal == t,
                                onClick = { onThermalChange(t) },
                                label = { Text(stringResource(labelRes)) },
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.guest_return_mode_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ReturnMode.entries.forEach { rm ->
                            val labelRes = when (rm) {
                                ReturnMode.REBOOT -> R.string.return_reboot
                                ReturnMode.SOFT_REBOOT -> R.string.return_soft_reboot
                                ReturnMode.FAST -> R.string.return_fast
                            }
                            FilterChip(
                                selected = returnMode == rm,
                                onClick = { onReturnModeChange(rm) },
                                label = { Text(stringResource(labelRes)) },
                            )
                        }
                    }

                    Spacer(Modifier.height(14.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (hostStatus.vmRunning) {
                            Button(
                                onClick = onLaunchOrStop,
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(18.dp),
                            ) {
                                Icon(Icons.Rounded.Stop, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(stringResource(R.string.action_stop_vm))
                            }
                        }
                        FilledTonalButton(
                            onClick = onSmokeTest,
                            modifier = if (hostStatus.vmRunning) Modifier else Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(18.dp),
                        ) {
                            Icon(Icons.Rounded.Terminal, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.action_smoke_test))
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ImagesTab(
    images: List<BaseImageInfo>,
    hostStatus: HostStatus,
    archivePath: String,
    displayName: String,
    oem: String,
    installProgress: Pair<Int, String>?,
    onArchivePathChange: (String) -> Unit,
    onDisplayNameChange: (String) -> Unit,
    onOemChange: (String) -> Unit,
    onPickArchive: () -> Unit,
    onInstallArchive: () -> Unit,
    onCreateContainerFromImage: (BaseImageInfo) -> Unit,
    onDeleteImage: (BaseImageInfo) -> Unit,
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text(
                text = stringResource(R.string.images_header_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // On-Device Zero-to-Ready Firmware Installer Card
        item {
            Card(
                shape = RoundedCornerShape(28.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Text(
                        text = stringResource(R.string.images_install_card_title),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.images_install_card_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))

                    OutlinedTextField(
                        value = archivePath,
                        onValueChange = onArchivePathChange,
                        label = { Text(stringResource(R.string.images_archive_path_label)) },
                        placeholder = { Text(stringResource(R.string.images_archive_path_hint)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = displayName,
                        onValueChange = onDisplayNameChange,
                        label = { Text(stringResource(R.string.images_display_name_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.images_oem_label),
                        style = MaterialTheme.typography.labelLarge,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(
                            "auto" to R.string.images_oem_auto,
                            "sony" to R.string.images_oem_sony,
                            "samsung" to R.string.images_oem_samsung,
                            "generic" to R.string.images_oem_generic,
                        ).forEach { (key, res) ->
                            FilterChip(
                                selected = oem == key,
                                onClick = { onOemChange(key) },
                                label = { Text(stringResource(res)) },
                            )
                        }
                    }

                    if (installProgress != null) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = stringResource(
                                R.string.images_installing_progress,
                                installProgress.first,
                                installProgress.second,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Spacer(Modifier.height(4.dp))
                        LinearProgressIndicator(
                            progress = { installProgress.first / 100f },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        FilledTonalButton(
                            onClick = onPickArchive,
                            enabled = installProgress == null,
                            shape = RoundedCornerShape(16.dp),
                        ) {
                            Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.action_pick_firmware))
                        }
                        Button(
                            onClick = onInstallArchive,
                            enabled = hostStatus.rootActive && hostStatus.ctlStaged &&
                                archivePath.isNotBlank() && installProgress == null,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(16.dp),
                        ) {
                            Text(stringResource(R.string.action_install))
                        }
                    }
                }
            }
        }

        if (images.isEmpty()) {
            item {
                Card(
                    shape = RoundedCornerShape(28.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        Text(stringResource(R.string.images_empty_title), style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.images_empty_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        items(images, key = { it.id }) { img ->
            Card(
                shape = RoundedCornerShape(28.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(text = img.name, style = MaterialTheme.typography.titleLarge)
                            Text(
                                text = stringResource(
                                    R.string.image_detail_line,
                                    img.oem.uppercase(),
                                    img.model,
                                    img.androidVersion,
                                    img.hardwareSku.ifBlank { img.socSku.ifBlank { "-" } },
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(onClick = { onDeleteImage(img) }) {
                            Icon(
                                imageVector = Icons.Rounded.Delete,
                                contentDescription = stringResource(R.string.action_delete),
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(
                            R.string.image_usage_line,
                            formatBytes(img.baseDiskBytes),
                            img.instanceCount,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.height(10.dp))
                    FilledTonalButton(
                        onClick = { onCreateContainerFromImage(img) },
                        enabled = hostStatus.rootActive && hostStatus.ctlStaged && img.ready,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.action_create_container_from_image))
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HostTab(
    hostStatus: HostStatus,
    hostError: String?,
    stealthAudit: StealthAuditReport?,
    strongBoxProbe: StrongBoxProbeReport?,
    onRunStrongBoxProbe: () -> Unit,
    onRunStealthAudit: () -> Unit,
    onLoadModules: () -> Unit,
    onInstallKsuHugepage: () -> Unit,
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text(
                text = stringResource(R.string.host_header_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (!hostStatus.rootActive) {
            item {
                Card(
                    shape = RoundedCornerShape(24.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    ),
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Warning, contentDescription = null)
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = hostError?.takeIf { it.isNotBlank() }
                                ?: stringResource(R.string.host_no_root_warning, BuildConfig.STAGE_DIR),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_identity)) {
                KeyValueRow(stringResource(R.string.host_row_model), "${hostStatus.model} (${hostStatus.device})")
                KeyValueRow(stringResource(R.string.host_row_soc), hostStatus.soc)
                KeyValueRow(stringResource(R.string.host_row_kernel), hostStatus.kernel)
                KeyValueRow(stringResource(R.string.host_row_verified_boot), hostStatus.verifiedBoot)
                KeyValueRow(stringResource(R.string.host_row_bootloader), hostStatus.bootloaderState)
                KeyValueRow(
                    stringResource(R.string.host_row_battery_temp),
                    stringResource(R.string.host_battery_temp_value, hostStatus.batteryTempDeciC / 10.0),
                )
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_subsystems)) {
                KeyValueRow(
                    stringResource(R.string.host_row_root),
                    stringResource(if (hostStatus.rootActive) R.string.state_ready else R.string.state_missing),
                )
                KeyValueRow(
                    stringResource(R.string.host_row_gunyah),
                    stringResource(if (hostStatus.gunyahReady) R.string.state_ready else R.string.state_missing),
                )
                KeyValueRow(
                    stringResource(R.string.host_row_kgsl),
                    stringResource(if (hostStatus.kgslReady) R.string.state_ready else R.string.state_missing),
                )
                KeyValueRow(
                    stringResource(R.string.host_row_drm),
                    stringResource(if (hostStatus.drmReady) R.string.state_ready else R.string.state_missing),
                )
                KeyValueRow(
                    stringResource(R.string.host_row_touch),
                    hostStatus.touchDev.ifBlank { stringResource(R.string.state_missing) },
                )
                KeyValueRow(stringResource(R.string.host_row_crosvm), hostStatus.crosvmVersion)
                KeyValueRow(
                    stringResource(R.string.host_row_ctl),
                    stringResource(if (hostStatus.ctlStaged) R.string.state_ready else R.string.state_missing),
                )
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_stealth)) {
                if (stealthAudit != null) {
                    KeyValueRow(
                        stringResource(R.string.stealth_row_overall),
                        stealthAudit.overall.uppercase(),
                    )
                    KeyValueRow(
                        stringResource(R.string.stealth_row_dtb),
                        "${stealthAudit.dtbClean.uppercase()} (${stealthAudit.dtbForbiddenHits})",
                    )
                    KeyValueRow(
                        stringResource(R.string.stealth_row_avb),
                        "${if (stealthAudit.avbSuccess) "OK" else "-"} / " +
                            "${if (stealthAudit.verifiedBootGreen) "GREEN" else "-"} / " +
                            "${if (stealthAudit.selinuxEnforcing) "ENFORCING" else "-"}",
                    )
                    KeyValueRow(
                        stringResource(R.string.stealth_row_native_io),
                        "${if (stealthAudit.nativeUfs) "OK" else "-"} / " +
                            "${if (stealthAudit.nativeTouch) "OK" else "-"} / " +
                            "${if (stealthAudit.nativeGpuKgsl) "OK" else "-"}",
                    )
                    KeyValueRow(
                        stringResource(R.string.stealth_row_display_gpu),
                        "${stealthAudit.ubwcDrmCommits} / ${stealthAudit.gpuExecErrors} / ${stealthAudit.dsiDmaTimeouts}",
                    )
                } else {
                    Text(
                        text = stringResource(R.string.stealth_not_run),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.height(10.dp))
                FilledTonalButton(
                    onClick = onRunStealthAudit,
                    enabled = hostStatus.rootActive,
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Text(stringResource(R.string.action_stealth_audit))
                }
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_strongbox)) {
                if (strongBoxProbe != null) {
                    KeyValueRow(
                        stringResource(R.string.stealth_row_overall),
                        if (strongBoxProbe.ok) "PASS" else "FAIL",
                    )
                    KeyValueRow(
                        stringResource(R.string.strongbox_row_strongbox),
                        if (strongBoxProbe.strongboxAvailable) {
                            "${strongBoxProbe.strongboxName} (${if (strongBoxProbe.strongboxAttestOk && strongBoxProbe.strongboxSignOk) "${strongBoxProbe.strongboxCerts} certs" else "ERR"})"
                        } else {
                            stringResource(R.string.state_missing)
                        },
                    )
                    KeyValueRow(
                        stringResource(R.string.strongbox_row_tee),
                        if (strongBoxProbe.teeAvailable) {
                            "${strongBoxProbe.teeName} (${if (strongBoxProbe.teeAttestOk && strongBoxProbe.teeSignOk) "${strongBoxProbe.teeCerts} certs" else "ERR"})"
                        } else {
                            stringResource(R.string.state_missing)
                        },
                    )
                } else {
                    Text(
                        text = stringResource(R.string.strongbox_not_probed),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.height(10.dp))
                FilledTonalButton(
                    onClick = onRunStrongBoxProbe,
                    enabled = hostStatus.rootActive && hostStatus.ctlStaged,
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_probe_strongbox))
                }
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_modules)) {
                KeyValueRow(
                    stringResource(R.string.host_row_ksu_hugepage),
                    stringResource(if (hostStatus.ksuHugepageInstalled) R.string.state_installed else R.string.state_not_installed),
                )
                KeyValueRow(
                    "gh_hugepage_reserve",
                    stringResource(if (hostStatus.modules.ghHugepageReserve) R.string.state_loaded else R.string.state_not_loaded),
                )
                KeyValueRow(
                    "gunyah_host_share",
                    stringResource(if (hostStatus.modules.gunyahHostShare) R.string.state_loaded else R.string.state_not_loaded),
                )
                KeyValueRow(
                    "gh_unmovable",
                    stringResource(if (hostStatus.modules.ghUnmovable) R.string.state_loaded else R.string.state_not_loaded),
                )
                KeyValueRow(
                    "udmabuf (msm_prime)",
                    stringResource(if (hostStatus.modules.udmabuf) R.string.state_loaded else R.string.state_not_loaded),
                )
                Spacer(Modifier.height(10.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilledTonalButton(
                        onClick = onLoadModules,
                        enabled = hostStatus.rootActive,
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Text(stringResource(R.string.action_load_modules))
                    }
                    if (!hostStatus.ksuHugepageInstalled && hostStatus.ksuHugepageStaged) {
                        OutlinedButton(
                            onClick = onInstallKsuHugepage,
                            enabled = hostStatus.rootActive,
                            shape = RoundedCornerShape(16.dp),
                        ) {
                            Text(stringResource(R.string.action_install_ksu_hugepage))
                        }
                    }
                }
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.host_card_memory)) {
                val mem = hostStatus.memory
                val ratio = if (mem.totalMb > 0) (mem.availableMb.toFloat() / mem.totalMb).coerceIn(0f, 1f) else 0f
                LinearProgressIndicator(
                    progress = { ratio },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(10.dp),
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(
                        R.string.host_mem_summary,
                        mem.availableMb,
                        mem.totalMb,
                        mem.hugepagePoolMb,
                        mem.maxGuestMb,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = stringResource(
                        R.string.host_mem_tuning,
                        mem.hostReserveMb,
                        mem.coalesceMb,
                        mem.parcelMb,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun SettingsTab(
    githubRepo: String,
    autoCheckUpdates: Boolean,
    updateState: UpdateUiState,
    lastConsoleOutput: String,
    onRepoChange: (String) -> Unit,
    onSaveRepo: () -> Unit,
    onAutoCheckChange: (Boolean) -> Unit,
    onCheckUpdates: () -> Unit,
    onPerformUpdate: (ReleaseUpdateInfo) -> Unit,
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text(
                text = stringResource(R.string.settings_header_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        item {
            TelemetryCard(title = stringResource(R.string.settings_updates_card)) {
                Text(
                    text = stringResource(
                        R.string.settings_installed_version,
                        BuildConfig.VERSION_NAME,
                        BuildConfig.VERSION_CODE,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = githubRepo,
                    onValueChange = onRepoChange,
                    label = { Text(stringResource(R.string.settings_repo_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.settings_auto_check),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Switch(checked = autoCheckUpdates, onCheckedChange = onAutoCheckChange)
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        onSaveRepo()
                        onCheckUpdates()
                    }) {
                        Text(stringResource(R.string.action_check_updates))
                    }
                    OutlinedButton(onClick = onSaveRepo) {
                        Text(stringResource(R.string.action_save))
                    }
                }
                Spacer(Modifier.height(8.dp))
                when (updateState) {
                    UpdateUiState.Checking -> Text(stringResource(R.string.update_checking))
                    is UpdateUiState.UpToDate -> Text(
                        stringResource(R.string.update_up_to_date, updateState.currentVersion),
                        color = MaterialTheme.colorScheme.primary,
                    )
                    is UpdateUiState.Available -> {
                        Text(
                            stringResource(R.string.update_available_title, updateState.info.tagName),
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(Modifier.height(6.dp))
                        FilledTonalButton(onClick = { onPerformUpdate(updateState.info) }) {
                            Text(stringResource(R.string.action_update_now))
                        }
                    }
                    is UpdateUiState.Error -> Text(
                        stringResource(R.string.update_error, updateState.message),
                        color = MaterialTheme.colorScheme.error,
                    )
                    else -> {}
                }
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.settings_language_card)) {
                Text(
                    text = stringResource(R.string.settings_language_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item {
            TelemetryCard(title = stringResource(R.string.settings_console_card)) {
                Text(
                    text = lastConsoleOutput.ifBlank { stringResource(R.string.settings_console_empty) },
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                )
            }
        }
    }
}

@Composable
private fun TelemetryCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text(text = title, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(10.dp))
            content()
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
        )
    }
}
