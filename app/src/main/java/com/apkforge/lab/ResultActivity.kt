package com.apkforge.lab

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import com.google.android.material.button.MaterialButton
import java.io.File

class ResultActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_result)

        val ok = intent.getBooleanExtra("success", false)
        val msg = intent.getStringExtra("message") ?: ""
        val path = intent.getStringExtra("path")

        val iv = findViewById<ImageView>(R.id.ivIcon)
        val tv = findViewById<TextView>(R.id.tvResult)
        val detail = findViewById<TextView>(R.id.tvDetail)
        val btnDl = findViewById<MaterialButton>(R.id.btnDownload)
        val btnMenu = findViewById<MaterialButton>(R.id.btnMenu)

        if (ok) {
            iv.setImageResource(android.R.drawable.checkbox_on_background)
            iv.setColorFilter(0xFF00C853.toInt())
            tv.text = "Thành công"
            tv.setTextColor(0xFF00C853.toInt())
            detail.text = msg
            btnDl.visibility = android.view.View.VISIBLE
            btnDl.setOnClickListener {
                if (path != null) {
                    val f = File(path)
                    if (f.exists()) {
                        Toast.makeText(this, "File: ${f.absolutePath}", Toast.LENGTH_LONG).show()
                        try {
                            val uri = Uri.fromFile(f)
                            val share = Intent(Intent.ACTION_VIEW)
                            share.setDataAndType(uri, "application/vnd.android.package-archive")
                            share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            startActivity(Intent.createChooser(share, "Mở APK"))
                        } catch (e: Exception) {
                            Toast.makeText(this, e.message, Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }
        } else {
            iv.setImageResource(android.R.drawable.ic_delete)
            iv.setColorFilter(0xFFD50000.toInt())
            tv.text = "Thất bại"
            tv.setTextColor(0xFFD50000.toInt())
            detail.text = msg
            btnDl.visibility = android.view.View.GONE
        }

        btnMenu.setOnClickListener {
            startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP))
            finish()
        }
    }
}
