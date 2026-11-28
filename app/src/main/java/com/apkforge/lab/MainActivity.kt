package com.apkforge.lab

import android.Manifest
import android.animation.ObjectAnimator
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.checkbox.MaterialCheckBox
import com.google.android.material.card.MaterialCardView
import java.io.File

class MainActivity : AppCompatActivity() {

    private var selectedUri: Uri? = null
    private var selectedPath: String? = null

    private val pickApk = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            selectedUri = uri
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            val name = uri.lastPathSegment ?: "selected.apk"
            findViewById<android.widget.TextView>(R.id.tvSelected).text = name
            findViewById<MaterialButton>(R.id.btnStart).isEnabled = true
            pulse(findViewById(R.id.btnStart))
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        requestStorage()

        findViewById<MaterialButton>(R.id.btnPick).setOnClickListener {
            pickApk.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*"))
        }

        findViewById<MaterialButton>(R.id.btnDownloads).setOnClickListener {
            try {
                val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val intent = Intent(Intent.ACTION_VIEW)
                intent.setDataAndType(Uri.fromFile(downloads), "resource/folder")
                startActivity(Intent.createChooser(Intent(Intent.ACTION_GET_CONTENT).setType("application/vnd.android.package-archive"), "Chọn APK"))
            } catch (_: Exception) {
                pickApk.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
            }
        }

        findViewById<MaterialButton>(R.id.btnStart).setOnClickListener {
            val uri = selectedUri
            if (uri == null) {
                Toast.makeText(this, "Chọn APK trước", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val opts = CrackOptions(
                patchLicense = findViewById<MaterialCheckBox>(R.id.cbLicense).isChecked,
                patchBilling = findViewById<MaterialCheckBox>(R.id.cbBilling).isChecked,
                patchSignature = findViewById<MaterialCheckBox>(R.id.cbSignature).isChecked,
                debuggable = findViewById<MaterialCheckBox>(R.id.cbDebuggable).isChecked,
                resign = findViewById<MaterialCheckBox>(R.id.cbResign).isChecked
            )
            val i = Intent(this, CrackActivity::class.java)
            i.putExtra("uri", uri.toString())
            i.putExtra("options", opts)
            startActivity(i)
        }

        findViewById<MaterialButton>(R.id.btnOpenCracked).setOnClickListener {
            val dir = File(getExternalFilesDir(null), "Cracked")
            if (!dir.exists()) dir.mkdirs()
            Toast.makeText(this, "Thư mục: ${dir.absolutePath}", Toast.LENGTH_LONG).show()
        }

        // entrance animation
        listOf(R.id.btnPick, R.id.btnDownloads, R.id.btnStart).forEachIndexed { idx, id ->
            val v = findViewById<View>(id)
            v.alpha = 0f
            v.translationY = 40f
            v.animate().alpha(1f).translationY(0f).setStartDelay((idx * 80).toLong())
                .setDuration(400).setInterpolator(DecelerateInterpolator()).start()
        }
    }

    private fun pulse(v: View) {
        ObjectAnimator.ofFloat(v, View.SCALE_X, 1f, 1.05f, 1f).setDuration(300).start()
        ObjectAnimator.ofFloat(v, View.SCALE_Y, 1f, 1.05f, 1f).setDuration(300).start()
    }

    private fun requestStorage() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (!Environment.isExternalStorageManager()) {
                    val i = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION)
                    i.data = Uri.parse("package:$packageName")
                    startActivity(i)
                }
            } else {
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.READ_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED
                ) {
                    ActivityCompat.requestPermissions(
                        this,
                        arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE),
                        1
                    )
                }
            }
        } catch (_: Exception) {}
    }
}
