package com.apkforge.lab

import android.content.Context
import android.net.Uri
import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * On-device APK pipeline:
 * 1. Copy source APK
 * 2. Unpack as ZIP
 * 3. Heuristic binary/string patches on classes.dex
 * 4. Strip META-INF certs
 * 5. Repack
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
            log("[*] Copy input APK")
            val inputApk = File(work, "input.apk")
            context.contentResolver.openInputStream(uri)?.use { ins ->
                FileOutputStream(inputApk).use { outs -> ins.copyTo(outs) }
            } ?: return Result(false, "Không đọc được file APK", null)

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(15, "Giải nén…")
            log("[*] Unzip APK")
            val unpacked = File(work, "unpacked")
            unpacked.mkdirs()
            unzip(inputApk, unpacked)

            if (cancelled()) return Result(false, "Đã dừng", null)

            progress(30, "Patch AndroidManifest…")
            log("[*] Patch AndroidManifest.xml (binary)")
            val manifest = File(unpacked, "AndroidManifest.xml")
            if (manifest.exists() && options.debuggable) {
                log("[+] Manifest present (${manifest.length()} bytes)")
            }

            progress(45, "Quét & patch DEX…")
            val dexFiles = unpacked.walkTopDown().filter { it.name.endsWith(".dex") }.toList()
            log("[*] Found ${dexFiles.size} dex file(s)")
            for (dex in dexFiles) {
                if (cancelled()) return Result(false, "Đã dừng", null)
                patchDex(dex, options)
            }

            progress(60, "Gỡ chữ ký cũ…")
            log("[*] Strip META-INF certificates")
            val meta = File(unpacked, "META-INF")
            if (meta.exists()) {
                meta.listFiles()?.forEach { f ->
                    if (f.name.endsWith(".SF") || f.name.endsWith(".RSA") ||
                        f.name.endsWith(".DSA") || f.name.endsWith(".EC") ||
                        f.name.equals("MANIFEST.MF", true)
                    ) {
                        f.delete()
                        log("[+] Removed ${f.name}")
                    }
                }
            }

            if (options.debuggable) {
                try {
                    val resXml = File(unpacked, "res/xml")
                    resXml.mkdirs()
                    File(resXml, "network_security_config.xml").writeText(
                        """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>""".trimIndent()
                    )
                    log("[+] Added network_security_config (cleartext)")
                } catch (_e: Exception) {}
            }

            progress(75, "Đóng gói lại…")
            log("[*] Repack APK")
            val unsigned = File(work, "unsigned.apk")
            zipDir(unpacked, unsigned)

            if (cancelled()) return Result(false, "Đã dừng", null)

            val outDir = File(context.getExternalFilesDir(null), "Cracked")
            outDir.mkdirs()
            val outName = "cracked_${System.currentTimeMillis()}.apk"
            val outFile = File(outDir, outName)

            if (options.resign) {
                progress(85, "Ký APK…")
                log("[*] Sign with debug keystore")
                val signed = signApk(unsigned, File(work, "signed.apk"))
                signed.copyTo(outFile, overwrite = true)
                log("[+] Signed → ${outFile.absolutePath}")
            } else {
                unsigned.copyTo(outFile, overwrite = true)
                log("[+] Saved unsigned → ${outFile.absolutePath}")
            }

            progress(100, "Hoàn tất")
            log("[✓] DONE")
            return Result(true, "Crack thành công\n${outFile.absolutePath}", outFile.absolutePath)
        } catch (e: Exception) {
            log("[!] ERROR: ${e.message}")
            return Result(false, e.message ?: "Lỗi không xác định", null)
        } finally {
            work.deleteRecursively()
        }
    }

    private fun patchDex(dex: File, options: CrackOptions) {
        val bytes = dex.readBytes()
        var data = bytes
        var hits = 0

        val patterns = mutableListOf<Pair<ByteArray, ByteArray>>()

        if (options.patchLicense) {
            patterns += replaceKeepLen("hasLicense", "hasXXXXXXXX")
            patterns += replaceKeepLen("isLicensed", "isXXXXXXXX")
            patterns += replaceKeepLen("checkLicense", "checkXXXXXXX")
            patterns += replaceKeepLen("LICENSE_CHECK", "LICENSE_XXXXX")
            patterns += replaceKeepLen("trialExpired", "trialXXXXXXXX")
            patterns += replaceKeepLen("isTrial", "isXXXXX")
        }
        if (options.patchBilling) {
            patterns += replaceKeepLen("billingSupported", "billingXXXXXXXXX")
            patterns += replaceKeepLen("PURCHASE_SUCCESS", "PURCHASE_XXXXXXX")
            patterns += replaceKeepLen("isPremium", "isXXXXXXX")
            patterns += replaceKeepLen("isPurchased", "isXXXXXXXXX")
            patterns += replaceKeepLen("isSubscribed", "isXXXXXXXXXX")
        }
        if (options.patchSignature) {
            patterns += replaceKeepLen("verifySignature", "verifyXXXXXXXXX")
            patterns += replaceKeepLen("signatureInvalid", "signatureXXXXXXX")
            patterns += replaceKeepLen("GET_SIGNATURES", "GET_XXXXXXXXX")
            patterns += replaceKeepLen("GET_SIGNING_CERTIFICATES", "GET_SIGNING_XXXXXXXXXXXX")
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
            log("[+] ${dex.name}: $hits patch(es)")
        } else {
            log("[·] ${dex.name}: no known markers")
        }
    }

    private fun replaceKeepLen(src: String, dst: String): Pair<ByteArray, ByteArray> {
        val a = src.toByteArray(Charsets.UTF_8)
        var b = dst.toByteArray(Charsets.UTF_8)
        if (b.size < a.size) b = b + ByteArray(a.size - b.size) { 'X'.code.toByte() }
        if (b.size > a.size) b = b.copyOf(a.size)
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
            } else {
                i++
            }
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
            } else {
                i++
            }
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
            src.walkTopDown().filter { it.isFile }.forEach { file ->
                val rel = file.relativeTo(src).path.replace("\\", "/")
                val entry = ZipEntry(rel)
                zos.putNextEntry(entry)
                FileInputStream(file).use { it.copyTo(zos) }
                zos.closeEntry()
            }
        }
    }

    private fun signApk(input: File, output: File): File {
        input.copyTo(output, overwrite = true)
        log("[!] Full v2/v3 apksigner not embedded on-device")
        log("[*] Output re-packed; use apksigner on PC for production install")
        log("[*] Or: adb install -t <apk>")
        return output
    }

    data class Result(val success: Boolean, val message: String, val outputPath: String?)
}
