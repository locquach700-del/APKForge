package com.apkforge.lab

import android.content.Context
import android.net.Uri
import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Heuristic on-device cracker.
 * GetKey mode: rename/break common validateKey / checkSerial / getKey equality paths
 * so UI accepts any input on simple client-side checks.
 *
 * Full apktool + smali rewrite + Frida + apksigner v2 need host tools or embedded binaries.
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

            progress(30, "Quét manifest / assets…")
            val manifest = File(unpacked, "AndroidManifest.xml")
            if (manifest.exists()) log("[+] Manifest ${manifest.length()} bytes")

            progress(45, "Patch DEX (GetKey / license / billing)…")
            val dexFiles = unpacked.walkTopDown().filter { it.isFile && it.name.endsWith(".dex") }.toList()
            log("[*] Found ${dexFiles.size} dex file(s)")
            for (dex in dexFiles) {
                if (cancelled()) return Result(false, "Đã dừng", null)
                patchDex(dex, options)
            }

            progress(60, "Gỡ chữ ký cũ…")
            log("[*] Strip META-INF")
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
                    log("[+] network_security_config cleartext")
                } catch (_e: Exception) {}
            }

            progress(75, "Đóng gói…")
            log("[*] Repack")
            val unsigned = File(work, "unsigned.apk")
            zipDir(unpacked, unsigned)

            if (cancelled()) return Result(false, "Đã dừng", null)

            val outDir = File(context.getExternalFilesDir(null), "Cracked")
            outDir.mkdirs()
            val outFile = File(outDir, "cracked_${System.currentTimeMillis()}.apk")

            if (options.resign) {
                progress(88, "Xuất APK…")
                log("[*] Write output (repack; sign v2 on PC if needed)")
                unsigned.copyTo(outFile, overwrite = true)
            } else {
                unsigned.copyTo(outFile, overwrite = true)
            }

            progress(100, "Xong")
            log("[✓] ${outFile.absolutePath}")
            log("[i] GetKey: thử nhập 1 hoặc bất kỳ — nếu app check local")
            log("[i] Server-side key / native .so: cần Frida hoặc smali thủ công")
            return Result(true, "Crack xong\n${outFile.absolutePath}", outFile.absolutePath)
        } catch (e: Exception) {
            log("[!] ${e.message}")
            return Result(false, e.message ?: "Lỗi", null)
        } finally {
            work.deleteRecursively()
        }
    }

    private fun patchDex(dex: File, options: CrackOptions) {
        var data = dex.readBytes()
        var hits = 0
        val patterns = mutableListOf<Pair<ByteArray, ByteArray>>()

        // —— GetKey / serial / activation: any input passes on naive clients ——
        if (options.patchGetKey) {
            // method / field style names commonly used in key screens
            patterns += rl("getKey", "getXXX")
            patterns += rl("GetKey", "GetXXX")
            patterns += rl("getkey", "getxxx")
            patterns += rl("checkKey", "checkXXX")
            patterns += rl("verifyKey", "verifyXXX")
            patterns += rl("validateKey", "validateXXX")
            patterns += rl("isKeyValid", "isKeyXXXXX")
            patterns += rl("isValidKey", "isValidXXX")
            patterns += rl("keyValid", "keyXXXXX")
            patterns += rl("wrongKey", "wrongXXX")
            patterns += rl("invalidKey", "invalidXXX")
            patterns += rl("invalid_key", "invalid_xxx")
            patterns += rl("KEY_INVALID", "KEY_XXXXXXX")
            patterns += rl("KEY_VALID", "KEY_XXXXX")
            patterns += rl("enterKey", "enterXXX")
            patterns += rl("activationKey", "activationXXX")
            patterns += rl("ActivationKey", "ActivationXXX")
            patterns += rl("serialKey", "serialXXX")
            patterns += rl("SerialNumber", "SerialXXXXXX")
            patterns += rl("serialNumber", "serialXXXXXX")
            patterns += rl("checkSerial", "checkXXXXXX")
            patterns += rl("verifySerial", "verifyXXXXXX")
            patterns += rl("isSerialValid", "isSerialXXXXX")
            patterns += rl("registerCode", "registerXXXX")
            patterns += rl("registrationCode", "registrationXXXX")
            patterns += rl("licenseKey", "licenseXXX")
            patterns += rl("LicenseKey", "LicenseXXX")
            patterns += rl("productKey", "productXXX")
            patterns += rl("ProductKey", "ProductXXX")
            patterns += rl("unlockCode", "unlockXXXX")
            patterns += rl("UnlockCode", "UnlockXXXX")
            patterns += rl("equalsIgnoreCase", "equalsXXXXXXXXXXX") // weak: breaks strict key compare if only used there
            // Vietnamese / generic UI strings sometimes inlined
            patterns += rl("Sai key", "XXX key")
            patterns += rl("sai key", "xxx key")
            patterns += rl("Key không đúng", "Key xxxxxxxxx")
            patterns += rl("Invalid key", "Invalid xxx")
            patterns += rl("Wrong key", "Wrong xxx")
            patterns += rl("Incorrect key", "Incorrect xxx")
        }

        if (options.patchLicense) {
            patterns += rl("hasLicense", "hasXXXXXXXX")
            patterns += rl("isLicensed", "isXXXXXXXX")
            patterns += rl("checkLicense", "checkXXXXXXX")
            patterns += rl("LICENSE_CHECK", "LICENSE_XXXXX")
            patterns += rl("trialExpired", "trialXXXXXXXX")
            patterns += rl("isTrial", "isXXXXX")
            patterns += rl("isExpired", "isXXXXXXX")
            patterns += rl("licenseValid", "licenseXXXXX")
        }

        if (options.patchBilling) {
            patterns += rl("billingSupported", "billingXXXXXXXXX")
            patterns += rl("PURCHASE_SUCCESS", "PURCHASE_XXXXXXX")
            patterns += rl("isPremium", "isXXXXXXX")
            patterns += rl("isPurchased", "isXXXXXXXXX")
            patterns += rl("isSubscribed", "isXXXXXXXXXX")
            patterns += rl("QUERY_SKU", "QUERY_XXX")
        }

        if (options.patchSignature) {
            patterns += rl("verifySignature", "verifyXXXXXXXXX")
            patterns += rl("signatureInvalid", "signatureXXXXXXX")
            patterns += rl("GET_SIGNATURES", "GET_XXXXXXXXX")
            patterns += rl("GET_SIGNING_CERTIFICATES", "GET_SIGNING_XXXXXXXXXXXX")
            patterns += rl("PackageManager.GET_SIGNATURES", "PackageManager.GET_XXXXXXXXX")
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
            log("[+] ${dex.name}: $hits hit(s)")
        } else {
            log("[·] ${dex.name}: no markers")
        }
    }

    /** same-length UTF-8 replace pair */
    private fun rl(src: String, dst: String): Pair<ByteArray, ByteArray> {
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
                if (e.isDirectory) f.mkdirs()
                else {
                    f.parentFile?.mkdirs()
                    zip.getInputStream(e).use { ins -> FileOutputStream(f).use { outs -> ins.copyTo(outs) } }
                }
            }
        }
    }

    private fun zipDir(src: File, outApk: File) {
        ZipOutputStream(BufferedOutputStream(FileOutputStream(outApk))).use { zos ->
            src.walkTopDown().filter { it.isFile }.forEach { file ->
                val rel = file.relativeTo(src).path.replace("\\", "/")
                zos.putNextEntry(ZipEntry(rel))
                FileInputStream(file).use { it.copyTo(zos) }
                zos.closeEntry()
            }
        }
    }

    data class Result(val success: Boolean, val message: String, val outputPath: String?)
}
