package com.apkforge.lab

import android.content.Context
import android.net.Uri
import java.io.*
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Conservative patcher + careful repack for installable APK.
 * Fix "There was a problem with the package":
 * - resources.arsc and .so stored uncompressed (STORED)
 * - strip old sigs cleanly
 * - do not corrupt zip structure
 */
class CrackEngine(
    private val context: Context,
    private val log: (String) -> Unit,
    private val progress: (Int, String) -> Unit,
    private val cancelled: () -> Boolean
) {

    fun run(uri: Uri, options: CrackOptions): Result {
        val work = File(context.cacheDir, "forge_${System.currentTimeMillis()}")
        work.mkdirs()
        try {
            progress(5, "Sao chép APK…")
            log("[*] Copy APK")
            val inputApk = File(work, "input.apk")
            context.contentResolver.openInputStream(uri)?.use { ins ->
                FileOutputStream(inputApk).use { outs -> ins.copyTo(outs) }
            } ?: return Result(false, "Không đọc được file APK", null)

            if (inputApk.length() < 1000) {
                return Result(false, "File APK không hợp lệ", null)
            }
            log("[+] ${inputApk.length()} bytes")

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(15, "Giải nén…")
            val unpacked = File(work, "unpacked")
            unpacked.mkdirs()
            // Remember original compression methods
            val compressionMap = mutableMapOf<String, Int>()
            unzip(inputApk, unpacked, compressionMap)
            log("[*] Entries: ${compressionMap.size}")

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(40, "Patch DEX…")
            val dexFiles = unpacked.walkTopDown()
                .filter { it.isFile && it.name.matches(Regex("classes[0-9]*\\.dex")) }
                .toList()
            var totalHits = 0
            for (dex in dexFiles) {
                if (cancelled()) return Result(false, "Đã dừng", null)
                totalHits += patchDexSafe(dex, options)
            }
            log("[*] Patch hits: $totalHits")

            progress(55, "Gỡ chữ ký cũ…")
            val meta = File(unpacked, "META-INF")
            if (meta.exists()) {
                meta.listFiles()?.forEach { f ->
                    val n = f.name.uppercase()
                    if (n.endsWith(".SF") || n.endsWith(".RSA") || n.endsWith(".DSA") ||
                        n.endsWith(".EC") || n == "MANIFEST.MF" || n.endsWith(".MF")
                    ) {
                        f.delete()
                        log("[+] Strip ${f.name}")
                    }
                }
            }

            progress(70, "Đóng gói (STORED arsc/so)…")
            val outFile = File(context.getExternalFilesDir(null), "Cracked")
                .apply { mkdirs() }
                .let { File(it, "cracked_${System.currentTimeMillis()}.apk") }

            zipDir(unpacked, outFile, compressionMap)
            log("[+] Packed ${outFile.length()} bytes")

            // Validate zip readable
            try {
                ZipFile(outFile).use { zf ->
                    val n = zf.entries().asSequence().count()
                    log("[+] Zip OK, $n entries")
                }
            } catch (e: Exception) {
                log("[!] Zip hỏng: ${e.message}")
                return Result(false, "APK zip hỏng sau pack: ${e.message}", null)
            }

            progress(100, "Xong")
            log("[✓] ${outFile.absolutePath}")
            log("[!] APK đã gỡ chữ ký cũ — máy có thể báo 'problem with the package'")
            log("[i] Cách cài chắc nhất:")
            log("[i] 1) Gỡ app gốc cùng package (nếu có)")
            log("[i] 2) PC: apksigner sign --ks debug.keystore out.apk")
            log("[i] 3) hoặc: adb install -t out.apk")
            log("[i] 4) Bật 'Cài app không rõ nguồn'")
            return Result(
                true,
                "Đã xử lý ($totalHits patch)\n${outFile.name}\n\nCần ký lại (apksigner) hoặc adb install -t nếu máy từ chối cài",
                outFile.absolutePath
            )
        } catch (e: Exception) {
            log("[!] ${e.message}")
            return Result(false, e.message ?: "Lỗi", null)
        } finally {
            try { work.deleteRecursively() } catch (_e: Exception) {}
        }
    }

    private fun patchDexSafe(dex: File, options: CrackOptions): Int {
        var data = dex.readBytes()
        if (data.size < 8 || data[0] != 'd'.code.toByte()) {
            log("[·] ${dex.name}: skip")
            return 0
        }
        var hits = 0
        val patterns = mutableListOf<Pair<ByteArray, ByteArray>>()
        if (options.patchGetKey) {
            listOf(
                "validateKey", "verifyKey", "checkKey", "isKeyValid", "isValidKey",
                "invalidKey", "InvalidKey", "wrongKey", "activationKey", "ActivationKey",
                "licenseKey", "LicenseKey", "productKey", "ProductKey", "unlockCode",
                "checkSerial", "verifySerial", "isSerialValid", "registerCode"
            ).forEach { patterns += rl(it) }
        }
        if (options.patchLicense) {
            listOf("checkLicense", "hasLicense", "isLicensed", "trialExpired", "licenseValid", "LICENSE_CHECK")
                .forEach { patterns += rl(it) }
        }
        if (options.patchBilling) {
            listOf("isPremium", "isPurchased", "isSubscribed", "billingSupported")
                .forEach { patterns += rl(it) }
        }
        if (options.patchSignature) {
            listOf("verifySignature", "signatureInvalid", "checkSignature")
                .forEach { patterns += rl(it) }
        }
        for ((from, to) in patterns) {
            val c = countOccurrences(data, from)
            if (c > 0) {
                hits += c
                data = replaceBytesApply(data, from, to)
            }
        }
        if (hits > 0) {
            dex.writeBytes(data)
            log("[+] ${dex.name}: $hits")
        }
        return hits
    }

    private fun rl(src: String): Pair<ByteArray, ByteArray> {
        val a = src.toByteArray(Charsets.UTF_8)
        val b = ByteArray(a.size) { i -> if (i < 2) a[i] else 'X'.code.toByte() }
        return a to b
    }

    private fun countOccurrences(hay: ByteArray, needle: ByteArray): Int {
        var count = 0
        var i = 0
        while (i <= hay.size - needle.size) {
            var ok = true
            for (j in needle.indices) if (hay[i + j] != needle[j]) { ok = false; break }
            if (ok) { count++; i += needle.size } else i++
        }
        return count
    }

    private fun replaceBytesApply(hay: ByteArray, needle: ByteArray, repl: ByteArray): ByteArray {
        val out = hay.copyOf()
        var i = 0
        while (i <= out.size - needle.size) {
            var ok = true
            for (j in needle.indices) if (out[i + j] != needle[j]) { ok = false; break }
            if (ok) {
                for (j in repl.indices) out[i + j] = repl[j]
                i += needle.size
            } else i++
        }
        return out
    }

    private fun unzip(apk: File, dest: File, compressionMap: MutableMap<String, Int>) {
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                compressionMap[e.name] = e.method
                val f = File(dest, e.name)
                if (e.isDirectory) {
                    f.mkdirs()
                } else {
                    f.parentFile?.mkdirs()
                    zip.getInputStream(e).use { ins ->
                        FileOutputStream(f).use { outs -> ins.copyTo(outs) }
                    }
                }
            }
        }
    }

    private fun zipDir(src: File, outApk: File, compressionMap: Map<String, Int>) {
        ZipOutputStream(BufferedOutputStream(FileOutputStream(outApk))).use { zos ->
            // Don't compress the whole stream level for STORED entries
            src.walkTopDown().filter { it.isFile }.forEach { file ->
                val rel = file.relativeTo(src).path.replace("\\", "/")
                if (rel.endsWith(".bak")) return@forEach
                val data = file.readBytes()
                val lower = rel.lowercase()
                val forceStored = lower.endsWith("resources.arsc") || lower.endsWith(".so")
                val orig = compressionMap[rel]
                val useStored = forceStored || orig == ZipEntry.STORED

                val entry = ZipEntry(rel)
                if (useStored) {
                    entry.method = ZipEntry.STORED
                    entry.size = data.size.toLong()
                    entry.compressedSize = data.size.toLong()
                    val crc = CRC32()
                    crc.update(data)
                    entry.crc = crc.value
                } else {
                    entry.method = ZipEntry.DEFLATED
                }
                zos.putNextEntry(entry)
                zos.write(data)
                zos.closeEntry()
            }
        }
    }

    data class Result(val success: Boolean, val message: String, val outputPath: String?)
}
