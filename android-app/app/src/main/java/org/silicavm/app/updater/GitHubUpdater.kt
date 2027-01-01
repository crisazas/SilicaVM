// SPDX-License-Identifier: GPL-3.0-only
package org.silicavm.app.updater

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.silicavm.app.BuildConfig
import org.silicavm.app.model.ReleaseUpdateInfo
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * GitHub Releases self-updater with SemVer comparison and optional SHA-256 verification.
 * Checks `/releases/latest` (with `/releases?per_page=5` fallback for pre-releases like alpha builds).
 */
class GitHubUpdater {

    suspend fun checkLatestRelease(
        repo: String,
        installedVersion: String = BuildConfig.VERSION_NAME,
    ): Result<ReleaseUpdateInfo?> = withContext(Dispatchers.IO) {
        try {
            val cleanRepo = repo.trim().removePrefix("https://github.com/").trim('/')
            val releaseObj = fetchLatestReleaseJson(cleanRepo)
                ?: return@withContext Result.success(null)

            val tag = releaseObj.optString("tag_name", "").trim()
            if (tag.isEmpty()) return@withContext Result.success(null)
            val remoteVersion = tag.removePrefix("v").removePrefix("V")

            if (!isNewerVersion(remoteVersion, installedVersion)) {
                return@withContext Result.success(null)
            }

            val assets = releaseObj.optJSONArray("assets") ?: JSONArray()
            var apkUrl: String? = null
            var apkName: String? = null
            var shaUrl: String? = null
            for (i in 0 until assets.length()) {
                val asset = assets.getJSONObject(i)
                val name = asset.optString("name", "")
                val url = asset.optString("browser_download_url", "")
                if (name.endsWith(".apk", ignoreCase = true) && apkUrl == null) {
                    apkUrl = url
                    apkName = name
                } else if (name.endsWith(".sha256", ignoreCase = true) ||
                    name.equals("SHA256SUMS", ignoreCase = true) ||
                    name.equals("SHA256SUMS.txt", ignoreCase = true)
                ) {
                    shaUrl = url
                }
            }

            Result.success(
                ReleaseUpdateInfo(
                    tagName = tag,
                    versionName = remoteVersion,
                    releaseNotes = releaseObj.optString("body", "").trim(),
                    htmlUrl = releaseObj.optString("html_url", "https://github.com/$cleanRepo/releases"),
                    apkDownloadUrl = apkUrl,
                    apkAssetName = apkName,
                    sha256AssetUrl = shaUrl,
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun fetchLatestReleaseJson(cleanRepo: String): JSONObject? {
        val latestUrl = "https://api.github.com/repos/$cleanRepo/releases/latest"
        val latestResp = httpGetString(latestUrl)
        if (latestResp.first == 200) {
            return JSONObject(latestResp.second)
        }
        // Fallback: if only pre-releases exist (common during alpha), GitHub returns 404 on /latest
        val listUrl = "https://api.github.com/repos/$cleanRepo/releases?per_page=5"
        val listResp = httpGetString(listUrl)
        if (listResp.first == 200) {
            val arr = JSONArray(listResp.second)
            for (i in 0 until arr.length()) {
                val item = arr.getJSONObject(i)
                if (!item.optBoolean("draft", false)) {
                    return item
                }
            }
            return null
        }
        if (listResp.first == 404) {
            // Repository has no published releases yet
            return null
        }
        throw IllegalStateException("GitHub API HTTP ${listResp.first}")
    }

    suspend fun downloadAndVerifyApk(
        context: Context,
        info: ReleaseUpdateInfo,
        onProgress: (Int) -> Unit,
        onVerifying: () -> Unit,
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            val url = info.apkDownloadUrl
                ?: return@withContext Result.failure(IllegalStateException("No APK asset attached"))

            val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
            val safeName = sanitizeApkName(info.apkAssetName)
            val outFile = File(updatesDir, safeName)
            if (!outFile.canonicalPath.startsWith(updatesDir.canonicalPath + File.separator)) {
                return@withContext Result.failure(SecurityException("Invalid APK asset filename"))
            }
            if (outFile.exists()) outFile.delete()

            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 30_000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "silicavm-app/${BuildConfig.VERSION_NAME}")
            }
            conn.connect()
            if (conn.responseCode !in 200..299) {
                return@withContext Result.failure(IllegalStateException("HTTP ${conn.responseCode}"))
            }

            val totalBytes = conn.contentLengthLong
            conn.inputStream.use { input ->
                FileOutputStream(outFile).use { output ->
                    val buf = ByteArray(32 * 1024)
                    var downloaded = 0L
                    var lastPct = -1
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        output.write(buf, 0, read)
                        downloaded += read
                        if (totalBytes > 0) {
                            val pct = ((downloaded * 100) / totalBytes).toInt().coerceIn(0, 100)
                            if (pct != lastPct) {
                                lastPct = pct
                                onProgress(pct)
                            }
                        }
                    }
                }
            }
            onProgress(100)

            // Fail-closed SHA-256 verification: require a valid checksum asset from the release
            val shaUrl = info.sha256AssetUrl
            if (shaUrl.isNullOrBlank()) {
                outFile.delete()
                return@withContext Result.failure(
                    SecurityException("Release is missing required SHA-256 checksum asset")
                )
            }
            onVerifying()
            val shaResp = httpGetString(shaUrl)
            if (shaResp.first !in 200..299) {
                outFile.delete()
                return@withContext Result.failure(
                    SecurityException("Failed to fetch SHA-256 checksum (HTTP ${shaResp.first})")
                )
            }
            val expected = extractExpectedSha256(shaResp.second, safeName)
            if (expected == null) {
                outFile.delete()
                return@withContext Result.failure(
                    SecurityException("Could not parse valid SHA-256 digest from release checksum asset")
                )
            }
            val actual = sha256File(outFile)
            if (!actual.equals(expected, ignoreCase = true)) {
                outFile.delete()
                return@withContext Result.failure(SecurityException("SHA-256 mismatch"))
            }

            Result.success(outFile)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun launchInstaller(context: Context, apkFile: File) {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    private fun httpGetString(urlStr: String): Pair<Int, String> {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 15_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "silicavm-app/${BuildConfig.VERSION_NAME}")
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
            code to body
        } finally {
            conn.disconnect()
        }
    }

    private fun sanitizeApkName(raw: String?): String {
        val base = raw?.trim()?.let { File(it).name } ?: ""
        val cleaned = base.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return if (cleaned.isBlank() || cleaned == "." || cleaned == ".." || !cleaned.endsWith(".apk", ignoreCase = true)) {
            "silicavm-update.apk"
        } else {
            cleaned
        }
    }

    private fun extractExpectedSha256(text: String, assetName: String?): String? {
        val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val hexRegex = Regex("([0-9a-fA-F]{64})")
        if (assetName != null) {
            for (line in lines) {
                if (line.contains(assetName)) {
                    hexRegex.find(line)?.let { return it.groupValues[1] }
                }
            }
        }
        return lines.firstNotNullOfOrNull { hexRegex.find(it)?.groupValues?.get(1) }
    }

    private fun sha256File(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { fis ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    companion object {
        /** Returns true if [remote] is strictly newer than [local] under SemVer rules. */
        fun isNewerVersion(remote: String, local: String): Boolean {
            val r = parseSemVer(remote)
            val l = parseSemVer(local)
            for (i in 0..2) {
                if (r.core[i] != l.core[i]) return r.core[i] > l.core[i]
            }
            // Stable release (empty pre-release) > pre-release (e.g., 0.1.0 > 0.1.0-alpha.1)
            if (r.pre.isEmpty() && l.pre.isNotEmpty()) return true
            if (r.pre.isNotEmpty() && l.pre.isEmpty()) return false
            val maxLen = maxOf(r.pre.size, l.pre.size)
            for (i in 0 until maxLen) {
                val rp = r.pre.getOrNull(i) ?: return false
                val lp = l.pre.getOrNull(i) ?: return true
                val rn = rp.toIntOrNull()
                val ln = lp.toIntOrNull()
                if (rn != null && ln != null) {
                    if (rn != ln) return rn > ln
                } else if (rp != lp) {
                    return rp > lp
                }
            }
            return false
        }

        private data class SemVer(val core: List<Int>, val pre: List<String>)

        private fun parseSemVer(raw: String): SemVer {
            val cleaned = raw.trim().removePrefix("v").removePrefix("V")
            val parts = cleaned.split("-", limit = 2)
            val core = parts[0].split(".").map { it.toIntOrNull() ?: 0 }.let {
                listOf(it.getOrElse(0) { 0 }, it.getOrElse(1) { 0 }, it.getOrElse(2) { 0 })
            }
            val pre = if (parts.size > 1 && parts[1].isNotBlank()) parts[1].split(".") else emptyList()
            return SemVer(core, pre)
        }
    }
}
