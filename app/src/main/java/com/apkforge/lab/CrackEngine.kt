package com.apkforge.lab

import android.content.Context
import android.net.Uri
import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Conservative on-device patcher.
 * - Only touches very specific license/key marker strings (same length)
 * - Does NOT patch generic APIs (equals, PackageManager, ...)
 * - Does NOT delete app code / resources / assets
 * - Only strips signature files in META-INF (required to resign)
 * - Preserves zip entry names and most structure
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
            log("[*] Copy APK (nguyên bản)")
            val inputApk = File(work, "input.apk")
            context.contentResolver.openInputStream(uri)?.use { ins ->
                FileOutputStream(inputApk).use { outs -> ins.copyTo(outs) }
            } ?: return Result(false, "Không đọc được file APK", null)

            if (inputApk.length() < 1000) {
                return Result(false, "File APK không hợp lệ hoặc quá nhỏ", null)
            }
            log("[+] Size: ${inputApk.length()} bytes")

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(15, "Giải nén…")
            log("[*] Unzip (giữ nguyên mọi file)")
            val unpacked = File(work, "unpacked")
            unpacked.mkdirs()
            unzip(inputApk, unpacked)

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(35, "Patch DEX an toàn…")
            val dexFiles = unpacked.walkTopDown()
                .filter { it.isFile && it.name.matches(Regex("classes[0-9]*\\.dex")) }
                .toList()
            log("[*] DEX: ${dexFiles.size} file")

            var totalHits = 0
            for (dex in dexFiles) {
                if (cancelled()) return Result(false, "Đã dừng", null)
                // Backup each dex before patch
                val bak = File(dex.absolutePath + ".bak")
                dex.copyTo(bak, overwrite = true)
                val hits = patchDexSafe(dex, options)
                totalHits += hits
                if (hits == 0) {
                    // restore exact original if nothing changed
                    bak.copyTo(dex, overwrite = true)
                }
                bak.delete()
            }
            log("[*] Tổng patch hits: $totalHits")
            if (totalHits == 0) {
                log("[!] Không thấy marker GetKey/license — APK giữ nguyên logic")
                log("[i] App có thể check server/native; heuristic không đụng để tránh văng")
            }

            progress(55, "Gỡ chữ ký cũ (META-INF)…")
            // Only remove signing artifacts — never touch code
            val meta = File(unpacked, "META-INF")
            if (meta.exists()) {
                meta.listFiles()?.forEach { f ->
                    val n = f.name.uppercase()
                    if (n.endsWith(".SF") || n.endsWith(".RSA") || n.endsWith(".DSA") ||
                        n.endsWith(".EC") || n == "MANIFEST.MF"
                    ) {
                        f.delete()
                        log("[+] Strip sign: ${f.name}")
                    }
                }
            }

            // Optional: add cleartext config only as NEW file, never overwrite existing
            if (options.debuggable) {
                try {
                    val resXml = File(unpacked, "res/xml")
                    val nsc = File(resXml, "network_security_config.xml")
                    if (!nsc.exists()) {
                        resXml.mkdirs()
                        nsc.writeText(
                            """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>""".trimIndent()
                        )
                        log("[+] Thêm network_security_config (file mới)")
                    } else {
                        log("[·] network_security_config đã có — không ghi đè")
                    }
                } catch (_e: Exception) {}
            }

            progress(75, "Đóng gói…")
            log("[*] Repack (giữ tên file / không xóa resource)")
            val outUnsigned = File(work, "out.apk")
            zipDir(unpacked, outUnsigned)

            if (cancelled()) return Result(false, "Đã dừng", null)

            val outDir = File(context.getExternalFilesDir(null), "Cracked")
            outDir.mkdirs()
            val outFile = File(outDir, "cracked_${System.currentTimeMillis()}.apk")
            outUnsigned.copyTo(outFile, overwrite = true)

            progress(100, "Hoàn tất")
            log("[✓] ${outFile.absolutePath}")
            log("[i] Cài: có thể cần gỡ bản gốc cùng package trước")
            log("[i] Nếu máy báo chữ ký: adb install -t file.apk")
            return Result(true, "Xong — $totalHits patch\n${outFile.name}", outFile.absolutePath)
        } catch (e: Exception) {
            log("[!] ${e.message}")
            return Result(false, e.message ?: "Lỗi", null)
        } finally {
            try { work.deleteRecursively() } catch (_e: Exception) {}
        }
    }

    /** Only specific markers, same length — no generic API names */
    private fun patchDexSafe(dex: File, options: CrackOptions): Int {
        var data = dex.readBytes()
        // Basic dex magic check
        if (data.size < 8 || data[0] != 'd'.code.toByte() || data[1] != 'e'.code.toByte()) {
            log("[·] ${dex.name}: không phải DEX hợp lệ, bỏ qua")
            return 0
        }

        var hits = 0
        val patterns = mutableListOf<Pair<ByteArray, ByteArray>>()

        if (options.patchGetKey) {
            // Narrow, key-screen specific — avoid equals/PackageManager/etc.
            patterns += rl("validateKey")
            patterns += rl("verifyKey")
            patterns += rl("checkKey")
            patterns += rl("isKeyValid")
            patterns += rl("isValidKey")
            patterns += rl("invalidKey")
            patterns += rl("InvalidKey")
            patterns += rl("wrongKey")
            patterns += rl("WrongKey")
            patterns += rl("activationKey")
            patterns += rl("ActivationKey")
            patterns += rl("licenseKey")
            patterns += rl("LicenseKey")
            patterns += rl("productKey")
            patterns += rl("ProductKey")
            patterns += rl("unlockCode")
            patterns += rl("UnlockCode")
            patterns += rl("checkSerial")
            patterns += rl("verifySerial")
            patterns += rl("isSerialValid")
            patterns += rl("registerCode")
            patterns += rl("registrationCode")
        }

        if (options.patchLicense) {
            patterns += rl("checkLicense")
            patterns += rl("hasLicense")
            patterns += rl("isLicensed")
            patterns += rl("trialExpired")
            patterns += rl("licenseValid")
            patterns += rl("LICENSE_CHECK")
        }

        if (options.patchBilling) {
            patterns += rl("isPremium")
            patterns += rl("isPurchased")
            patterns += rl("isSubscribed")
            patterns += rl("billingSupported")
        }

        if (options.patchSignature) {
            // Only explicit verify helpers — not GET_SIGNATURES API name
            patterns += rl("verifySignature")
            patterns += rl("signatureInvalid")
            patterns += rl("checkSignature")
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
        } else {
            log("[·] ${dex.name}: 0")
        }
        return hits
    }

    /** Replace with X-padding same length — keeps dex string ids stable enough for many apps */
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
            for (j in needle.indices) {
                if (hay[i + j] != needle[j]) {
                    ok = false
                    break
                }
            }
            if (ok) {
                count++
                i += needle.size
            } else i++
        }
        return count
    }

    private fun replaceBytesApply(hay: ByteArray, needle: ByteArray, repl: ByteArray): ByteArray {
        val out = hay.copyOf()
        var i = 0
        while (i <= out.size - needle.size) {
            var ok = true
            for (j in needle.indices) {
                if (out[i + j] != needle[j]) {
                    ok = false
                    break
                }
            }
            if (ok) {
                for (j in repl.indices) out[i + j] = repl[j]
                i += needle.size
            } else i++
        }
        return out
    }

    private fun unzip(apk: File, dest: File) {
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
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

    private fun zipDir(src: File, outApk: File) {
        ZipOutputStream(BufferedOutputStream(FileOutputStream(outApk))).use { zos ->
            // resources.arsc and *.so often need STORED — use DEFLATED for simplicity;
            // most installers still accept. Critical: do not omit any file.
            src.walkTopDown().filter { it.isFile }.forEach { file ->
                val rel = file.relativeTo(src).path.replace("\\", "/")
                // skip our backups if any
                if (rel.endsWith(".bak")) return@forEach
                val entry = ZipEntry(rel)
                zos.putNextEntry(entry)
                FileInputStream(file).use { it.copyTo(zos) }
                zos.closeEntry()
            }
        }
    }

    data class Result(val success: Boolean, val message: String, val outputPath: String?)
}
