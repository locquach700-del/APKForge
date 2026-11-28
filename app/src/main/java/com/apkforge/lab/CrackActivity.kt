package com.apkforge.lab

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.progressindicator.LinearProgressIndicator
import kotlinx.coroutines.*

class CrackActivity : AppCompatActivity() {

    private val handler = Handler(Looper.getMainLooper())
    private var job: Job? = null
    private var stopped = false
    private var startElapsed = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_crack)

        val uriStr = intent.getStringExtra("uri") ?: run { finish(); return }
        val uri = Uri.parse(uriStr)
        @Suppress("UNCHECKED_CAST")
        val options = (intent.getSerializableExtra("options") as? CrackOptions) ?: CrackOptions()

        val tvTimer = findViewById<TextView>(R.id.tvTimer)
        val tvStatus = findViewById<TextView>(R.id.tvStatus)
        val tvLog = findViewById<TextView>(R.id.tvLog)
        val tvPercent = findViewById<TextView>(R.id.tvPercent)
        val progress = findViewById<LinearProgressIndicator>(R.id.progress)
        val scroll = findViewById<ScrollView>(R.id.scrollLog)
        val btnStop = findViewById<MaterialButton>(R.id.btnStop)

        startElapsed = SystemClock.elapsedRealtime()
        val timerTick = object : Runnable {
            override fun run() {
                val sec = ((SystemClock.elapsedRealtime() - startElapsed) / 1000).toInt()
                tvTimer.text = String.format("%02d:%02d", sec / 60, sec % 60)
                if (!stopped) handler.postDelayed(this, 500)
            }
        }
        handler.post(timerTick)

        btnStop.setOnClickListener {
            stopped = true
            job?.cancel()
            append(tvLog, scroll, "[!] Stopped by user")
            goResult(false, "Đã dừng bởi người dùng", null)
        }

        job = CoroutineScope(Dispatchers.Main).launch {
            val result = withContext(Dispatchers.IO) {
                CrackEngine(
                    context = this@CrackActivity,
                    log = { msg ->
                        runOnUiThread { append(tvLog, scroll, msg) }
                    },
                    progress = { p, st ->
                        runOnUiThread {
                            progress.setProgressCompat(p, true)
                            tvPercent.text = "$p%"
                            tvStatus.text = st
                        }
                    },
                    cancelled = { stopped }
                ).run(uri, options)
            }
            if (!stopped) {
                goResult(result.success, result.message, result.outputPath)
            }
        }
    }

    private fun append(tv: TextView, scroll: ScrollView, line: String) {
        tv.append(line + "\n")
        scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
    }

    private fun goResult(ok: Boolean, msg: String, path: String?) {
        stopped = true
        val i = Intent(this, ResultActivity::class.java)
        i.putExtra("success", ok)
        i.putExtra("message", msg)
        i.putExtra("path", path)
        startActivity(i)
        finish()
    }

    override fun onDestroy() {
        stopped = true
        job?.cancel()
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }
}
